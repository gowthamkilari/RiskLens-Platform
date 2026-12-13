"""FastAPI helpers: request context middleware and caller identity checks."""
import logging
import re
import time
import uuid
from dataclasses import dataclass

from fastapi import Depends, FastAPI, Header, HTTPException, Request

from .logs import request_id_var
from .security import verify_internal_token

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9\-]{8,64}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


def install_request_context(app: FastAPI, service: str) -> None:
    access_log = logging.getLogger(f"{service}.access")

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        incoming = request.headers.get("x-request-id", "")
        request_id = incoming if REQUEST_ID_PATTERN.match(incoming) else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            if request.url.path != "/health":
                access_log.info(
                    "request", extra={"fields": {
                        "method": request.method, "path": request.url.path,
                        "status": response.status_code, "ms": elapsed_ms,
                    }},
                )
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = request_id
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response


@dataclass(frozen=True)
class Identity:
    user_id: str
    username: str
    roles: tuple[str, ...]


def build_auth_dependencies(internal_token: str):
    """Returns (internal_only, require_roles) bound to the service's shared token.

    Services never see end-user credentials. The gateway validates the JWT and
    forwards the identity in headers, signed off by the internal token.
    """

    def internal_only(x_internal_token: str = Header(default="")) -> None:
        if not verify_internal_token(x_internal_token, internal_token):
            raise HTTPException(status_code=401, detail="Untrusted caller")

    def current_identity(
        _: None = Depends(internal_only),
        x_user_id: str = Header(default=""),
        x_user_name: str = Header(default=""),
        x_user_roles: str = Header(default=""),
    ) -> Identity:
        if not x_user_name:
            raise HTTPException(status_code=401, detail="Missing identity")
        roles = tuple(r for r in x_user_roles.split(",") if r)
        return Identity(user_id=x_user_id, username=x_user_name, roles=roles)

    def require_roles(*allowed: str):
        allowed_set = set(allowed)

        def check(identity: Identity = Depends(current_identity)) -> Identity:
            if not allowed_set.intersection(identity.roles):
                raise HTTPException(status_code=403, detail="Insufficient role")
            return identity

        return check

    return internal_only, require_roles
