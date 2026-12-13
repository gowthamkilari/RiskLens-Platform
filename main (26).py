import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from rl_common.audit_client import AuditClient
from rl_common.db import Database, init_schema, wait_for_db
from rl_common.logs import configure_logging
from rl_common.roles import ADMIN, ALL_ROLES
from rl_common.security import create_access_token, hash_password, verify_password
from rl_common.web import Identity, build_auth_dependencies, install_request_context

from . import config
from .models import Base, User
from .policy import invalid_roles, is_locked, password_problems, register_failure

configure_logging("auth", config.LOG_LEVEL)
log = logging.getLogger("auth")

db = Database(config.DATABASE_URL)
get_session = db.session_dependency()
internal_only, require_roles = build_auth_dependencies(config.INTERNAL_TOKEN)
audit = AuditClient(config.AUDIT_URL, config.INTERNAL_TOKEN, "auth")

# Verified against when the username does not exist, so response time does not
# reveal which usernames are real.
DUMMY_HASH = hash_password("not-a-real-password-1")

USERNAME_PATTERN = r"^[a-z0-9_.-]{3,64}$"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def seed_admin() -> None:
    problems = password_problems(config.ADMIN_PASSWORD, config.ADMIN_USERNAME)
    with db.session_factory() as session:
        if session.scalar(select(User.id).limit(1)) is not None:
            return
        if problems:
            raise RuntimeError("ADMIN_PASSWORD is too weak: " + "; ".join(problems))
        session.add(User(
            username=config.ADMIN_USERNAME.lower(),
            password_hash=hash_password(config.ADMIN_PASSWORD),
            roles=ADMIN, is_active=True, failed_attempts=0, created_at=utc_now(),
        ))
        try:
            session.commit()
            log.info("created initial admin account")
        except IntegrityError:
            session.rollback()  # another worker got there first


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_db(db.engine)
    init_schema(db.engine, Base.metadata)
    seed_admin()
    yield
    await audit.aclose()


docs = {} if config.ENABLE_DOCS else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="RiskLens Auth Service", lifespan=lifespan, **docs)
install_request_context(app, "auth")


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    username: str = Field(pattern=USERNAME_PATTERN)
    password: str = Field(max_length=256)
    roles: list[str] = Field(min_length=1, max_length=5)


class UserUpdate(BaseModel):
    roles: list[str] | None = Field(default=None, min_length=1, max_length=5)
    is_active: bool | None = None
    unlock: bool | None = None


def user_out(user: User) -> dict:
    return {
        "id": user.id, "username": user.username,
        "roles": user.roles.split(","), "is_active": user.is_active,
        "locked": is_locked(user.locked_until, time.time()),
        "created_at": user.created_at,
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/login", dependencies=[Depends(internal_only)])
def login(body: LoginIn, session: Session = Depends(get_session),
          x_client_ip: str = Header(default="unknown")):
    now = time.time()
    username = body.username.strip().lower()
    user = session.scalar(select(User).where(User.username == username))
    denied = HTTPException(status_code=401, detail="Invalid credentials or account locked")

    if user is None or not user.is_active:
        verify_password(body.password, DUMMY_HASH)
        audit.emit(username, "login_failed", "auth", {"ip": x_client_ip, "reason": "unknown_or_inactive"})
        raise denied

    if is_locked(user.locked_until, now):
        audit.emit(username, "login_blocked", "auth", {"ip": x_client_ip, "reason": "locked"})
        raise denied

    if not verify_password(body.password, user.password_hash):
        user.failed_attempts, user.locked_until = register_failure(user.failed_attempts, now)
        session.commit()
        reason = "locked_now" if user.locked_until else "bad_password"
        audit.emit(username, "login_failed", "auth", {"ip": x_client_ip, "reason": reason})
        raise denied

    user.failed_attempts = 0
    user.locked_until = None
    session.commit()
    roles = user.roles.split(",")
    token = create_access_token(
        secret=config.JWT_SECRET, username=user.username, user_id=user.id,
        roles=roles, ttl_seconds=config.TOKEN_TTL_SECONDS, issuer=config.JWT_ISSUER,
    )
    audit.emit(username, "login_success", "auth", {"ip": x_client_ip})
    return {"access_token": token, "token_type": "bearer",
            "expires_in": config.TOKEN_TTL_SECONDS, "roles": roles}


any_user = require_roles(*ALL_ROLES)
admin_only = require_roles(ADMIN)


@app.get("/me")
def me(identity: Identity = Depends(any_user)):
    return {"username": identity.username, "roles": list(identity.roles)}


@app.get("/users")
def list_users(session: Session = Depends(get_session), _: Identity = Depends(admin_only)):
    users = session.scalars(select(User).order_by(User.id)).all()
    return [user_out(u) for u in users]


@app.post("/users", status_code=201)
def create_user(body: UserCreate, session: Session = Depends(get_session),
                actor: Identity = Depends(admin_only)):
    bad_roles = invalid_roles(body.roles)
    if bad_roles:
        raise HTTPException(status_code=422, detail=f"Unknown roles: {', '.join(bad_roles)}")
    problems = password_problems(body.password, body.username)
    if problems:
        raise HTTPException(status_code=422, detail="Password " + "; ".join(problems))
    user = User(
        username=body.username, password_hash=hash_password(body.password),
        roles=",".join(sorted(set(body.roles))), is_active=True,
        failed_attempts=0, created_at=utc_now(),
    )
    session.add(user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=409, detail="Username already exists")
    audit.emit(actor.username, "user_created", f"user/{user.username}", {"roles": user.roles})
    return user_out(user)


@app.patch("/users/{username}")
def update_user(username: str, body: UserUpdate, session: Session = Depends(get_session),
                actor: Identity = Depends(admin_only)):
    user = session.scalar(select(User).where(User.username == username.lower()))
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    changes = {}
    if body.roles is not None:
        bad_roles = invalid_roles(body.roles)
        if bad_roles:
            raise HTTPException(status_code=422, detail=f"Unknown roles: {', '.join(bad_roles)}")
        user.roles = ",".join(sorted(set(body.roles)))
        changes["roles"] = user.roles
    if body.is_active is not None:
        if user.username == actor.username and body.is_active is False:
            raise HTTPException(status_code=409, detail="You cannot deactivate your own account")
        user.is_active = body.is_active
        changes["is_active"] = body.is_active
    if body.unlock:
        user.failed_attempts = 0
        user.locked_until = None
        changes["unlocked"] = True
    session.commit()
    audit.emit(actor.username, "user_updated", f"user/{user.username}", changes)
    return user_out(user)
