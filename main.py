import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from rl_common.db import Database, init_schema, wait_for_db
from rl_common.logs import configure_logging
from rl_common.roles import ADMIN, AUDITOR
from rl_common.web import build_auth_dependencies, install_request_context

from . import config
from .chain import GENESIS_HASH, ChainVerifier, compute_hash
from .models import IMMUTABLE_DDL, AuditEvent, Base

configure_logging("audit", config.LOG_LEVEL)
log = logging.getLogger("audit")

db = Database(config.DATABASE_URL)
get_session = db.session_dependency()
internal_only, require_roles = build_auth_dependencies(config.INTERNAL_TOKEN)
read_access = require_roles(ADMIN, AUDITOR)

APPEND_LOCK_ID = 7_340_002
VERIFY_BATCH = 1000


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_db(db.engine)
    init_schema(db.engine, Base.metadata, IMMUTABLE_DDL)
    log.info("audit service ready")
    yield


docs = {} if config.ENABLE_DOCS else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="RiskLens Audit Service", lifespan=lifespan, **docs)
install_request_context(app, "audit")


class EventIn(BaseModel):
    actor: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=64)
    resource: str = Field(default="", max_length=200)
    source: str = Field(min_length=1, max_length=32)
    detail: dict = Field(default_factory=dict)


def event_to_dict(row: AuditEvent) -> dict:
    return {
        "id": row.id, "ts": row.ts, "actor": row.actor, "action": row.action,
        "resource": row.resource, "source": row.source,
        "detail": json.loads(row.detail), "hash": row.hash,
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/events", status_code=201, dependencies=[Depends(internal_only)])
def append_event(body: EventIn, session: Session = Depends(get_session)):
    detail_text = json.dumps(body.detail, sort_keys=True, default=str)
    ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    # One writer at a time so every event links to the true previous hash.
    if db.engine.dialect.name == "postgresql":
        session.execute(text(f"SELECT pg_advisory_xact_lock({APPEND_LOCK_ID})"))
    last_hash = session.scalar(select(AuditEvent.hash).order_by(AuditEvent.id.desc()).limit(1))
    prev_hash = last_hash or GENESIS_HASH
    row = AuditEvent(
        ts=ts, actor=body.actor, action=body.action, resource=body.resource,
        source=body.source, detail=detail_text, prev_hash=prev_hash,
        hash=compute_hash(prev_hash, ts, body.actor, body.action, body.resource,
                          body.source, detail_text),
    )
    session.add(row)
    session.commit()
    return {"id": row.id, "hash": row.hash}


@app.get("/events", dependencies=[Depends(read_access)])
def list_events(
    actor: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
):
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc())
    if actor:
        stmt = stmt.where(AuditEvent.actor == actor)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    rows = session.scalars(stmt.limit(limit).offset(offset)).all()
    return [event_to_dict(r) for r in rows]


@app.get("/verify", dependencies=[Depends(read_access)])
def verify(session: Session = Depends(get_session)):
    verifier = ChainVerifier()
    last_id = 0
    while True:
        batch = session.scalars(
            select(AuditEvent).where(AuditEvent.id > last_id)
            .order_by(AuditEvent.id).limit(VERIFY_BATCH)
        ).all()
        if not batch:
            break
        for row in batch:
            ok = verifier.feed({
                "id": row.id, "ts": row.ts, "actor": row.actor, "action": row.action,
                "resource": row.resource, "source": row.source, "detail": row.detail,
                "prev_hash": row.prev_hash, "hash": row.hash,
            })
            if not ok:
                return {"valid": False, "checked": verifier.checked,
                        "first_invalid_id": verifier.first_invalid_id}
        last_id = batch[-1].id
    return {"valid": True, "checked": verifier.checked, "first_invalid_id": None}
