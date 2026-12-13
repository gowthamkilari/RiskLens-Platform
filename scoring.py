"""Risk scoring and control-gap rules. No framework imports, easy to test."""
from dataclasses import dataclass
from datetime import date, timedelta

# How much of the inherent score a control removes, by tested effectiveness.
EFFECTIVENESS_REDUCTION = {
    "effective": 0.6,
    "partially_effective": 0.3,
    "ineffective": 0.0,
    "untested": 0.0,
}

DEFAULT_APPETITE = 9.0
HIGH_INHERENT = 10

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class ControlView:
    id: int
    name: str
    owner: str | None
    effectiveness: str
    last_tested: date | None
    test_frequency_days: int


@dataclass(frozen=True)
class RiskView:
    id: int
    title: str
    owner: str | None
    likelihood: int
    impact: int
    status: str


@dataclass(frozen=True)
class Gap:
    code: str
    severity: str
    message: str
    control_id: int | None = None

    def as_dict(self) -> dict:
        return {"code": self.code, "severity": self.severity,
                "message": self.message, "control_id": self.control_id}


def inherent_score(likelihood: int, impact: int) -> int:
    return likelihood * impact


def rating(score: float) -> str:
    if score >= 17:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def combined_reduction(effectiveness_values: list[str]) -> float:
    remaining = 1.0
    for value in effectiveness_values:
        remaining *= 1.0 - EFFECTIVENESS_REDUCTION.get(value, 0.0)
    return 1.0 - remaining


def residual_score(inherent: float, effectiveness_values: list[str]) -> float:
    return round(inherent * (1.0 - combined_reduction(effectiveness_values)), 1)


def next_test_due(control: ControlView) -> date | None:
    if control.last_tested is None:
        return None
    return control.last_tested + timedelta(days=control.test_frequency_days)


def find_gaps(risk: RiskView, controls: list[ControlView], today: date,
              appetite: float = DEFAULT_APPETITE) -> list[Gap]:
    if risk.status == "closed":
        return []

    gaps: list[Gap] = []
    inherent = inherent_score(risk.likelihood, risk.impact)
    residual = residual_score(inherent, [c.effectiveness for c in controls])

    if not controls and inherent >= HIGH_INHERENT:
        gaps.append(Gap("NO_CONTROL", "high",
                        f"Inherent score {inherent} but no control is mapped to this risk"))
    elif controls and combined_reduction([c.effectiveness for c in controls]) == 0 \
            and inherent >= HIGH_INHERENT:
        gaps.append(Gap("WEAK_CONTROLS", "high",
                        "Controls are mapped but none is tested as effective"))

    if residual > appetite and risk.status != "accepted":
        gaps.append(Gap("ABOVE_APPETITE", "high",
                        f"Residual score {residual} is above the appetite of {appetite:g}"))

    for control in controls:
        due = next_test_due(control)
        if control.last_tested is None:
            gaps.append(Gap("NEVER_TESTED", "medium",
                            f"Control '{control.name}' has never been tested", control.id))
        elif due is not None and due < today:
            days = (today - due).days
            gaps.append(Gap("TEST_OVERDUE", "medium",
                            f"Control '{control.name}' test is {days} day(s) overdue", control.id))
        if not (control.owner or "").strip():
            gaps.append(Gap("CONTROL_NO_OWNER", "low",
                            f"Control '{control.name}' has no owner", control.id))

    if not (risk.owner or "").strip():
        gaps.append(Gap("RISK_NO_OWNER", "low", "Risk has no owner"))

    gaps.sort(key=lambda g: SEVERITY_ORDER[g.severity])
    return gaps


def csv_safe(value) -> str:
    """Neutralise spreadsheet formulas in exported cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
