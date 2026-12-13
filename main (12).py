import asyncio
import logging
from contextlib import asynccontextmanager
from urllib.parse import quote

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from rl_common.audit_client import AuditClient
from rl_common.logs import configure_logging, request_id_var
from rl_common.ratelimit import RateLimiter
from rl_common.security import TokenError, decode_access_token
from rl_common.web import install_request_context

from . import config
from .policy import FORBIDDEN, NOT_FOUND, PUBLIC, clean_path, decide

configure_logging("gateway", config.LOG_LEVEL)
log = logging.getLogger("gateway")

audit = AuditClient(config.UPSTREAMS["audit"], config.INTERNAL_TOKEN, "gateway")
ip_limiter = RateLimiter(config.GENERAL_RATE_PER_MIN, 60)
login_limiter = RateLimiter(config.LOGIN_RATE_PER_MIN, 60)
user_limiter = RateLimiter(config.GENERAL_RATE_PER_MIN, 60)

FORWARDED_REQUEST_HEADERS = ("content-type", "accept")
FORWARDED_RESPONSE_HEADERS = ("content-type", "content-disposition", "retry-after")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.http = httpx.AsyncClient(
        timeout=httpx.Timeout(config.UPSTREAM_TIMEOUT, connect=3.0),
        limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
    )
    log.info("gateway ready")
    yield
    await app.state.http.aclose()
    await audit.aclose()


docs = {} if config.ENABLE_DOCS else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="RiskLens Gateway", lifespan=lifespan, **docs)
install_request_context(app, "gateway")


def too_many(retry_after: float) -> JSONResponse:
    return JSONResponse(
        {"detail": "Too many requests"}, status_code=429,
        headers={"Retry-After": str(max(1, int(retry_after) + 1))})


def client_ip(request: Request) -> str:
    # Deliberately ignores X-Forwarded-For: it is client-controlled unless a
    # trusted proxy rewrites it. Put the real proxy's address handling here
    # when deploying behind a load balancer.
    return request.client.host if request.client else "unknown"


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/ready")
async def ready(request: Request):
    async def probe(name: str, url: str):
        try:
            r = await request.app.state.http.get(url + "/health", timeout=2.0)
            return name, r.status_code == 200
        except httpx.HTTPError:
            return name, False

    results = dict(await asyncio.gather(*(probe(n, u) for n, u in config.UPSTREAMS.items())))
    status = 200 if all(results.values()) else 503
    return JSONResponse({"upstreams": results}, status_code=status)


@app.api_route("/api/v1/{service}/{path:path}",
               methods=["GET", "POST", "PATCH", "DELETE"])
async def proxy(service: str, path: str, request: Request):
    ip = client_ip(request)

    allowed, retry = ip_limiter.check(ip)
    if not allowed:
        return too_many(retry)

    cleaned = clean_path(path)
    if cleaned is None:
        raise HTTPException(status_code=400, detail="Invalid path")
    if service not in config.UPSTREAMS:
        raise HTTPException(status_code=404, detail="Not found")
    key = f"{service}/{cleaned}"
    method = request.method

    # Work out who is calling. A bad or missing token only matters if the route is not public.
    claims = None
    auth_header = request.headers.get("authorization", "")
    token_error = None
    if auth_header.lower().startswith("bearer "):
        try:
            claims = decode_access_token(auth_header[7:].strip(),
                                         secret=config.JWT_SECRET, issuer=config.JWT_ISSUER)
        except TokenError as exc:
            token_error = str(exc)
    roles = set(claims["roles"]) if claims else None

    decision = decide(method, key, roles)
    if decision == NOT_FOUND:
        raise HTTPException(status_code=404, detail="Not found")
    if decision != PUBLIC and claims is None:
        log.info("rejected unauthenticated request", extra={"fields": {"route": key, "why": token_error or "no token"}})
        raise HTTPException(status_code=401, detail="Authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    if decision == FORBIDDEN:
        await audit.aemit(claims["sub"], "access_denied", key, {"method": method, "ip": ip})
        raise HTTPException(status_code=403, detail="Insufficient role")
    if decision == PUBLIC and key == "auth/login":
        allowed, retry = login_limiter.check(ip)
        if not allowed:
            return too_many(retry)
    if claims is not None:
        allowed, retry = user_limiter.check(claims["sub"])
        if not allowed:
            return too_many(retry)

    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > config.MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Request body too large")
    body = await request.body()
    if len(body) > config.MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Request body too large")

    # Only a small allow-list of client headers is passed on. Identity headers are
    # always rebuilt here, never copied from the caller.
    headers = {h: request.headers[h] for h in FORWARDED_REQUEST_HEADERS if h in request.headers}
    headers["X-Internal-Token"] = config.INTERNAL_TOKEN
    headers["X-Request-ID"] = request_id_var.get()
    headers["X-Client-IP"] = ip
    if claims is not None:
        headers["X-User-Id"] = str(claims.get("uid", ""))
        headers["X-User-Name"] = claims["sub"]
        headers["X-User-Roles"] = ",".join(claims["roles"])

    upstream_url = f"{config.UPSTREAMS[service]}/{quote(cleaned, safe='/')}"
    try:
        upstream = await request.app.state.http.request(
            method, upstream_url, params=request.query_params, content=body or None,
            headers=headers)
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="Upstream timed out")
    except httpx.HTTPError:
        log.exception("upstream call failed")
        raise HTTPException(status_code=502, detail="Upstream unavailable")

    response_headers = {h: upstream.headers[h] for h in FORWARDED_RESPONSE_HEADERS
                        if h in upstream.headers and h != "content-type"}
    return Response(content=upstream.content, status_code=upstream.status_code,
                    media_type=upstream.headers.get("content-type"),
                    headers=response_headers)
