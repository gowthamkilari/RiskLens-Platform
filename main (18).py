import csv
import io
import logging
from collections import Counter
from contextlib import asynccontextmanager
from datetime import date

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from rl_common.audit_client import AuditClient
from rl_common.db import Database, init_schema, wait_for_db
from rl_common.logs import configure_logging
from rl_common.roles import ADMIN, ALL_ROLES, RISK_MANAGER
from rl_common.web import Identity, build_auth_dependencies, install_request_context

from . import config
from .models import Base, Control, Risk
from .schemas import ControlIn, ControlUpdate, RiskIn, RiskUpdate
from .scoring import (ControlView, RiskView, csv_safe, find_gaps, inherent_score,
                      rating, residual_score)

configure_logging("risk", config.LOG_LEVEL)
log = logging.getLogger("risk")

db = Database(config.DATABASE_URL)
get_session = db.session_dependency()
_, require_roles = build_auth_dependencies(config.INTERNAL_TOKEN)
can_read = require_roles(*ALL_ROLES)
can_write = require_roles(ADMIN, RISK_MANAGER)
admin_only = require_roles(ADMIN)
audit = AuditClient(config.AUDIT_URL, config.INTERNAL_TOKEN, "risk")


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_db(db.engine)
    init_schema(db.engine, Base.metadata)
    log.info("risk service ready")
    yield
    await audit.aclose()


docs = {} if config.ENABLE_DOCS else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="RiskLens Risk Service", lifespan=lifespan, **docs)
install_request_context(app, "risk")


def control_view(c: Control) -> ControlView:
    return ControlView(c.id, c.name, c.owner, c.effectiveness, c.last_tested,
                       c.test_frequency_days)


def risk_view(r: Risk) -> RiskView:
    return RiskView(r.id, r.title, r.owner, r.likelihood, r.impact, r.status)


def control_out(c: Control) -> dict:
    return {
        "id": c.id, "name": c.name, "control_type": c.control_type, "owner": c.owner,
        "effectiveness": c.effectiveness,
        "last_tested": c.last_tested.isoformat() if c.last_tested else None,
        "test_frequency_days": c.test_frequency_days,
    }


def risk_out(r: Risk, today: date) -> dict:
    controls = [control_view(c) for c in r.controls]
    inherent = inherent_score(r.likelihood, r.impact)
    residual = residual_score(inherent, [c.effectiveness for c in controls])
    gaps = find_gaps(risk_view(r), controls, today, config.RISK_APPETITE)
    return {
        "id": r.id, "title": r.title, "description": r.description,
        "category": r.category, "owner": r.owner, "status": r.status,
        "likelihood": r.likelihood, "impact": r.impact,
        "inherent_score": inherent, "inherent_rating": rating(inherent),
        "residual_score": residual, "residual_rating": rating(residual),
        "controls": [control_out(c) for c in r.controls],
        "gaps": [g.as_dict() for g in gaps],
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


def load_risk(session: Session, risk_id: int) -> Risk:
    risk = session.scalar(
        select(Risk).options(selectinload(Risk.controls)).where(Risk.id == risk_id))
    if risk is None:
        raise HTTPException(status_code=404, detail="Risk not found")
    return risk


def load_all(session: Session, status: str | None = None, category: str | None = None,
             limit: int = 200, offset: int = 0) -> list[Risk]:
    stmt = select(Risk).options(selectinload(Risk.controls)).order_by(Risk.id)
    if status:
        stmt = stmt.where(Risk.status == status)
    if category:
        stmt = stmt.where(Risk.category == category)
    return list(session.scalars(stmt.limit(limit).offset(offset)).all())


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/risks", status_code=201)
def create_risk(body: RiskIn, session: Session = Depends(get_session),
                actor: Identity = Depends(can_write)):
    risk = Risk(**body.model_dump(), created_by=actor.username)
    session.add(risk)
    session.commit()
    audit.emit(actor.username, "risk_created", f"risk/{risk.id}",
               {"title": risk.title, "likelihood": risk.likelihood, "impact": risk.impact})
    return risk_out(load_risk(session, risk.id), date.today())


@app.get("/risks")
def list_risks(status: str | None = Query(default=None, max_length=16),
               category: str | None = Query(default=None, max_length=32),
               limit: int = Query(default=50, ge=1, le=200),
               offset: int = Query(default=0, ge=0),
               session: Session = Depends(get_session),
               _: Identity = Depends(can_read)):
    today = date.today()
    return [risk_out(r, today) for r in load_all(session, status, category, limit, offset)]


@app.get("/risks/{risk_id}")
def get_risk(risk_id: int, session: Session = Depends(get_session),
             _: Identity = Depends(can_read)):
    return risk_out(load_risk(session, risk_id), date.today())


@app.patch("/risks/{risk_id}")
def update_risk(risk_id: int, body: RiskUpdate, session: Session = Depends(get_session),
                actor: Identity = Depends(can_write)):
    risk = load_risk(session, risk_id)
    changes = body.model_dump(exclude_unset=True)
    for field in ("title", "category", "likelihood", "impact", "status"):
        if field in changes and changes[field] is None:
            raise HTTPException(status_code=422, detail=f"{field} cannot be null")
    for field, value in changes.items():
        setattr(risk, field, value)
    session.commit()
    audit.emit(actor.username, "risk_updated", f"risk/{risk.id}", changes)
    return risk_out(load_risk(session, risk_id), date.today())


@app.delete("/risks/{risk_id}", status_code=204)
def delete_risk(risk_id: int, session: Session = Depends(get_session),
                actor: Identity = Depends(admin_only)):
    risk = load_risk(session, risk_id)
    title = risk.title
    session.delete(risk)
    session.commit()
    audit.emit(actor.username, "risk_deleted", f"risk/{risk_id}", {"title": title})
    return Response(status_code=204)


@app.post("/risks/{risk_id}/controls", status_code=201)
def add_control(risk_id: int, body: ControlIn, session: Session = Depends(get_session),
                actor: Identity = Depends(can_write)):
    risk = load_risk(session, risk_id)
    control = Control(risk_id=risk.id, **body.model_dump())
    session.add(control)
    session.commit()
    audit.emit(actor.username, "control_added", f"risk/{risk_id}/control/{control.id}",
               {"name": control.name, "effectiveness": control.effectiveness})
    return control_out(control)


@app.patch("/controls/{control_id}")
def update_control(control_id: int, body: ControlUpdate,
                   session: Session = Depends(get_session),
                   actor: Identity = Depends(can_write)):
    control = session.get(Control, control_id)
    if control is None:
        raise HTTPException(status_code=404, detail="Control not found")
    changes = body.model_dump(exclude_unset=True)
    for field in ("name", "control_type", "effectiveness", "test_frequency_days"):
        if field in changes and changes[field] is None:
            raise HTTPException(status_code=422, detail=f"{field} cannot be null")
    for field, value in changes.items():
        setattr(control, field, value)
    session.commit()
    audit.emit(actor.username, "control_updated", f"control/{control_id}",
               {k: (v.isoformat() if isinstance(v, date) else v) for k, v in changes.items()})
    return control_out(control)


@app.delete("/controls/{control_id}", status_code=204)
def delete_control(control_id: int, session: Session = Depends(get_session),
                   actor: Identity = Depends(admin_only)):
    control = session.get(Control, control_id)
    if control is None:
        raise HTTPException(status_code=404, detail="Control not found")
    session.delete(control)
    session.commit()
    audit.emit(actor.username, "control_deleted", f"control/{control_id}", {})
    return Response(status_code=204)


@app.get("/gaps")
def list_gaps(severity: str | None = Query(default=None, pattern="^(high|medium|low)$"),
              session: Session = Depends(get_session), _: Identity = Depends(can_read)):
    today = date.today()
    out = []
    for risk in load_all(session, limit=5000):
        for gap in find_gaps(risk_view(risk), [control_view(c) for c in risk.controls],
                             today, config.RISK_APPETITE):
            if severity and gap.severity != severity:
                continue
            out.append({"risk_id": risk.id, "risk_title": risk.title, **gap.as_dict()})
    return out


@app.get("/summary")
def summary(session: Session = Depends(get_session), _: Identity = Depends(can_read)):
    today = date.today()
    risks = [r for r in load_all(session, limit=5000) if r.status != "closed"]
    heatmap = [[0] * 5 for _ in range(5)]  # rows: impact 5..1, cols: likelihood 1..5
    residual_ratings: Counter = Counter()
    gap_counts: Counter = Counter()
    for risk in risks:
        heatmap[5 - risk.impact][risk.likelihood - 1] += 1
        controls = [control_view(c) for c in risk.controls]
        residual = residual_score(inherent_score(risk.likelihood, risk.impact),
                                  [c.effectiveness for c in controls])
        residual_ratings[rating(residual)] += 1
        for gap in find_gaps(risk_view(risk), controls, today, config.RISK_APPETITE):
            gap_counts[gap.severity] += 1
    return {
        "open_risks": len(risks),
        "residual_rating_counts": dict(residual_ratings),
        "gap_counts": dict(gap_counts),
        "heatmap_inherent": {"rows": "impact 5 to 1", "cols": "likelihood 1 to 5",
                             "cells": heatmap},
        "risk_appetite": config.RISK_APPETITE,
    }


@app.get("/export/risks.csv")
def export_csv(session: Session = Depends(get_session), _: Identity = Depends(can_read)):
    today = date.today()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "title", "category", "owner", "status", "inherent_score",
                     "residual_score", "residual_rating", "controls", "gaps"])
    for risk in load_all(session, limit=5000):
        data = risk_out(risk, today)
        writer.writerow([csv_safe(v) for v in (
            data["id"], data["title"], data["category"], data["owner"], data["status"],
            data["inherent_score"], data["residual_score"], data["residual_rating"],
            len(data["controls"]), "; ".join(g["code"] for g in data["gaps"]),
        )])
    return Response(
        content=buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="risk-register.csv"'},
    )
