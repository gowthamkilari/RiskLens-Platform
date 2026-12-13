"""Model risk tiering and statistical validation checks (no web framework here)."""
from dataclasses import dataclass

import numpy as np

PSI_WARN = 0.10
PSI_FAIL = 0.25
DISPARATE_IMPACT_MIN = 0.80
PSI_EPSILON = 1e-4


def risk_tier(uses_pii: bool, autonomy_level: int, business_impact: int,
              external_facing: bool) -> str:
    """autonomy_level: 1 human decides, 2 human in the loop, 3 fully automated.
    business_impact: 1 low, 2 medium, 3 high."""
    score = (2 if uses_pii else 0) + autonomy_level + business_impact + (1 if external_facing else 0)
    if score >= 7:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def population_stability_index(baseline, current, bins: int = 10) -> float:
    base = np.asarray(baseline, dtype=float)
    cur = np.asarray(current, dtype=float)
    if base.size < 30 or cur.size < 30:
        raise ValueError("need at least 30 observations in both samples")
    if not (np.isfinite(base).all() and np.isfinite(cur).all()):
        raise ValueError("samples must contain only finite numbers")

    if base.min() == base.max():
        raise ValueError("baseline sample has no variation")
    cuts = np.unique(np.quantile(base, np.linspace(0, 1, bins + 1)[1:-1]))

    def shares(values):
        idx = np.searchsorted(cuts, values, side="right")
        counts = np.bincount(idx, minlength=cuts.size + 1).astype(float)
        return np.clip(counts / counts.sum(), PSI_EPSILON, None)

    expected = shares(base)
    actual = shares(cur)
    return float(np.sum((actual - expected) * np.log(actual / expected)))


def disparate_impact(groups: dict[str, tuple[int, int]]):
    """groups maps name -> (favourable outcomes, total). Returns (ratio, low, high)
    or None when it cannot be computed."""
    rates = {name: fav / total for name, (fav, total) in groups.items() if total > 0}
    if len(rates) < 2:
        return None
    low = min(rates, key=rates.get)
    high = max(rates, key=rates.get)
    if rates[high] == 0:
        return None
    return rates[low] / rates[high], low, high


@dataclass
class Finding:
    check: str
    status: str  # pass | review | fail
    detail: str

    def as_dict(self) -> dict:
        return {"check": self.check, "status": self.status, "detail": self.detail}


def evaluate(*, baseline=None, current=None, groups=None, metric=None) -> dict:
    """metric is a dict: name, value, threshold, higher_is_better."""
    findings: list[Finding] = []
    psi_value = None
    di_value = None

    if baseline is not None and current is not None:
        psi_value = round(population_stability_index(baseline, current), 4)
        if psi_value >= PSI_FAIL:
            findings.append(Finding("data_drift", "fail",
                                    f"PSI {psi_value} is at or above {PSI_FAIL}: significant shift"))
        elif psi_value >= PSI_WARN:
            findings.append(Finding("data_drift", "review",
                                    f"PSI {psi_value} is between {PSI_WARN} and {PSI_FAIL}: moderate shift"))
        else:
            findings.append(Finding("data_drift", "pass", f"PSI {psi_value} is stable"))

    if groups:
        result = disparate_impact({k: (v[0], v[1]) for k, v in groups.items()})
        if result is None:
            findings.append(Finding("fairness", "review",
                                    "Disparate impact could not be computed from the group data"))
        else:
            ratio, low, high = result
            di_value = round(ratio, 4)
            if ratio < DISPARATE_IMPACT_MIN:
                findings.append(Finding(
                    "fairness", "fail",
                    f"Ratio {di_value} ({low} vs {high}) is below the {DISPARATE_IMPACT_MIN} threshold"))
            else:
                findings.append(Finding(
                    "fairness", "pass",
                    f"Ratio {di_value} ({low} vs {high}) meets the {DISPARATE_IMPACT_MIN} threshold"))

    if metric:
        value, threshold = metric["value"], metric["threshold"]
        ok = value >= threshold if metric.get("higher_is_better", True) else value <= threshold
        direction = "at least" if metric.get("higher_is_better", True) else "at most"
        findings.append(Finding(
            "performance", "pass" if ok else "fail",
            f"{metric['name']} is {value:g}, required {direction} {threshold:g}"))

    if not findings:
        raise ValueError("no checks were supplied")

    statuses = {f.status for f in findings}
    overall = "fail" if "fail" in statuses else "review" if "review" in statuses else "pass"
    return {
        "result": overall,
        "psi": psi_value,
        "disparate_impact_ratio": di_value,
        "findings": [f.as_dict() for f in findings],
    }


def approval_blockers(tier: str, latest_result: str | None, registered_by: str,
                      approver: str) -> list[str]:
    blockers = []
    if latest_result is None:
        blockers.append("no validation has been recorded")
    elif latest_result == "fail":
        blockers.append("latest validation failed")
    elif latest_result == "review" and tier == "high":
        blockers.append("high-tier models need a clean validation pass")
    if registered_by == approver:
        blockers.append("approver cannot be the person who registered the model")
    return blockers
