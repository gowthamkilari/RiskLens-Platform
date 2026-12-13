"""Which roles may call which routes. Anything not listed here is denied."""
import re
from dataclasses import dataclass

from rl_common.roles import ADMIN, ALL_ROLES, AUDITOR, MODEL_VALIDATOR, RISK_MANAGER


@dataclass(frozen=True)
class Rule:
    methods: frozenset
    pattern: re.Pattern
    roles: frozenset | None  # None means the route is public


def rule(methods: str, pattern: str, roles) -> Rule:
    return Rule(frozenset(methods.split()), re.compile(pattern),
                None if roles is None else frozenset(roles))


ID = r"[0-9]{1,10}"
USER = r"[a-z0-9_.-]{3,64}"

RULES = [
    # auth
    rule("POST", r"^auth/login$", None),
    rule("GET", r"^auth/me$", ALL_ROLES),
    rule("GET POST", r"^auth/users$", {ADMIN}),
    rule("PATCH", rf"^auth/users/{USER}$", {ADMIN}),

    # risk register
    rule("GET", rf"^risk/(risks|gaps|summary|export/risks\.csv)$", ALL_ROLES),
    rule("GET", rf"^risk/risks/{ID}$", ALL_ROLES),
    rule("POST", r"^risk/risks$", {ADMIN, RISK_MANAGER}),
    rule("PATCH", rf"^risk/risks/{ID}$", {ADMIN, RISK_MANAGER}),
    rule("POST", rf"^risk/risks/{ID}/controls$", {ADMIN, RISK_MANAGER}),
    rule("PATCH", rf"^risk/controls/{ID}$", {ADMIN, RISK_MANAGER}),
    rule("DELETE", rf"^risk/(risks|controls)/{ID}$", {ADMIN}),

    # AI model governance
    rule("GET", r"^ai/(models|summary)$", ALL_ROLES),
    rule("GET", rf"^ai/models/{ID}(/validations)?$", ALL_ROLES),
    rule("POST", r"^ai/models$", {ADMIN, RISK_MANAGER, MODEL_VALIDATOR}),
    rule("POST", rf"^ai/models/{ID}/(validations|approve|retire)$", {ADMIN, MODEL_VALIDATOR}),

    # audit trail
    rule("GET", r"^audit/(events|verify)$", {ADMIN, AUDITOR}),
]

PUBLIC = "public"
ALLOWED = "allowed"
FORBIDDEN = "forbidden"
NOT_FOUND = "not_found"


def find_rule(method: str, key: str) -> Rule | None:
    for r in RULES:
        if method in r.methods and r.pattern.match(key):
            return r
    return None


def decide(method: str, key: str, roles: set | None) -> str:
    """roles is None when the caller has not authenticated."""
    matched = find_rule(method, key)
    if matched is None:
        return NOT_FOUND
    if matched.roles is None:
        return PUBLIC
    if roles is None or not (matched.roles & roles):
        return FORBIDDEN
    return ALLOWED


def clean_path(path: str) -> str | None:
    """Normalises the part of the URL after the service name. None means reject."""
    if "\\" in path or "\x00" in path or "//" in path:
        return None
    parts = path.strip("/").split("/")
    if any(p in ("..", ".") for p in parts):
        return None
    return "/".join(parts)
