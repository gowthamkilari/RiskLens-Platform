import json
import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from rl_common.audit_client import AuditClient
from rl_common.db import Database, init_schema, wait_for_db
from rl_common.logs import configure_logging
from rl_common.roles import ADMIN, ALL_ROLES, MODEL_VALIDATOR, RISK_MANAGER
from rl_common.web import Identity, build_auth_dependencies, install_request_context

from . import config
from .governance import approval_blockers, evaluate, risk_tier
from .models import AIModel, Base, Validation
from .schemas import ModelIn, ValidationIn

configure_logging("ai", config.LOG_LEVEL)
log = logging.getLogger("ai")

db = Database(config.DATABASE_URL)
get_session = db.session_dependency()
_, require_roles = build_auth_dependencies(config.INTERNAL_TOKEN)
can_read = require_roles(*ALL_ROLES)
can_register = require_roles(ADMIN, RISK_MANAGER, MODEL_VALIDATOR)
can_validate = require_roles(ADMIN, MODEL_VALIDATOR)
audit = AuditClient(config.AUDIT_URL, config.INTERNAL_TOKEN, "ai")


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_db(db.engine)
    init_schema(db.engine, Base.metadata)
    log.info("ai governance service ready")
    yield
    await audit.aclose()


docs = {} if config.ENABLE_DOCS else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="RiskLens AI Governance Service", lifespan=lifespan, **docs)
install_request_context(app, "ai")


def validation_out(v: Validation) -> dict:
    return {
        "id": v.id, "model_id": v.model_id, "run_by": v.run_by,
        "run_at": v.run_at.isoformat(), "result": v.result, "psi": v.psi,
        "disparate_impact_ratio": v.disparate_impact_ratio,
        "findings": json.loads(v.findings),
    }


def model_out(m: AIModel) -> dict:
    latest = m.validations[-1] if m.validations else None
    return {
        "id": m.id, "name": m.name, "version": m.version, "owner": m.owner,
        "use_case": m.use_case, "uses_pii": m.uses_pii,
        "autonomy_level": m.autonomy_level, "business_impact": m.business_impact,
        "external_facing": m.external_facing, "tier": m.tier, "status": m.status,
        "registered_by": m.registered_by, "approved_by": m.approved_by,
        "created_at": m.created_at.isoformat(),
        "latest_validation": validation_out(latest) if latest else None,
    }


def load_model(session: Session, model_id: int) -> AIModel:
    model = session.scalar(select(AIModel).options(selectinload(AIModel.validations))
                           .where(AIModel.id == model_id))
    if model is None:
        raise HTTPException(status_code=404, detail="Model not found")
    return model


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/models", status_code=201)
def register_model(body: ModelIn, session: Session = Depends(get_session),
                   actor: Identity = Depends(can_register)):
    tier = risk_tier(body.uses_pii, body.autonomy_level, body.business_impact,
                     body.external_facing)
    model = AIModel(**body.model_dump(), tier=tier, status="registered",
                    registered_by=actor.username)
    session.add(model)
    session.commit()
    audit.emit(actor.username, "model_registered", f"model/{model.id}",
               {"name": model.name, "version": model.version, "tier": tier})
    return model_out(load_model(session, model.id))


@app.get("/models")
def list_models(tier: str | None = Query(default=None, pattern="^(low|medium|high)$"),
                status: str | None = Query(default=None, max_length=20),
                limit: int = Query(default=50, ge=1, le=200),
                offset: int = Query(default=0, ge=0),
                session: Session = Depends(get_session),
                _: Identity = Depends(can_read)):
    stmt = select(AIModel).options(selectinload(AIModel.validations)).order_by(AIModel.id)
    if tier:
        stmt = stmt.where(AIModel.tier == tier)
    if status:
        stmt = stmt.where(AIModel.status == status)
    return [model_out(m) for m in session.scalars(stmt.limit(limit).offset(offset)).all()]


@app.get("/models/{model_id}")
def get_model(model_id: int, session: Session = Depends(get_session),
              _: Identity = Depends(can_read)):
    return model_out(load_model(session, model_id))


@app.post("/models/{model_id}/validations", status_code=201)
def run_validation(model_id: int, body: ValidationIn,
                   session: Session = Depends(get_session),
                   actor: Identity = Depends(can_validate)):
    model = load_model(session, model_id)
    if model.status == "retired":
        raise HTTPException(status_code=409, detail="Model is retired")
    groups = ({k: (v.favourable, v.total) for k, v in body.groups.items()}
              if body.groups else None)
    try:
        outcome = evaluate(
            baseline=body.baseline, current=body.current, groups=groups,
            metric=body.metric.model_dump() if body.metric else None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    record = Validation(
        model_id=model.id, run_by=actor.username, result=outcome["result"],
        psi=outcome["psi"], disparate_impact_ratio=outcome["disparate_impact_ratio"],
        findings=json.dumps(outcome["findings"]))
    session.add(record)
    model.status = "under_validation" if outcome["result"] != "pass" else "validated"
    session.commit()
    audit.emit(actor.username, "model_validated", f"model/{model.id}",
               {"result": outcome["result"], "psi": outcome["psi"],
                "di_ratio": outcome["disparate_impact_ratio"]})
    return validation_out(record)


@app.get("/models/{model_id}/validations")
def list_validations(model_id: int, session: Session = Depends(get_session),
                     _: Identity = Depends(can_read)):
    model = load_model(session, model_id)
    return [validation_out(v) for v in reversed(model.validations)]


@app.post("/models/{model_id}/approve")
def approve_model(model_id: int, session: Session = Depends(get_session),
                  actor: Identity = Depends(can_validate)):
    model = load_model(session, model_id)
    if model.status in ("retired", "approved"):
        raise HTTPException(status_code=409, detail=f"Model is already {model.status}")
    latest = model.validations[-1].result if model.validations else None
    blockers = approval_blockers(model.tier, latest, model.registered_by, actor.username)
    if blockers:
        audit.emit(actor.username, "model_approval_blocked", f"model/{model.id}",
                   {"blockers": blockers})
        raise HTTPException(status_code=409, detail="Cannot approve: " + "; ".join(blockers))
    model.status = "approved"
    model.approved_by = actor.username
    session.commit()
    audit.emit(actor.username, "model_approved", f"model/{model.id}", {"tier": model.tier})
    return model_out(model)


@app.post("/models/{model_id}/retire")
def retire_model(model_id: int, session: Session = Depends(get_session),
                 actor: Identity = Depends(can_validate)):
    model = load_model(session, model_id)
    if model.status == "retired":
        raise HTTPException(status_code=409, detail="Model is already retired")
    model.status = "retired"
    session.commit()
    audit.emit(actor.username, "model_retired", f"model/{model.id}", {})
    return model_out(model)


@app.get("/summary")
def summary(session: Session = Depends(get_session), _: Identity = Depends(can_read)):
    by_tier = dict(session.execute(
        select(AIModel.tier, func.count()).group_by(AIModel.tier)).all())
    by_status = dict(session.execute(
        select(AIModel.status, func.count()).group_by(AIModel.status)).all())
    return {"by_tier": by_tier, "by_status": by_status}
