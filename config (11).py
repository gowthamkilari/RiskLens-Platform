import os

from rl_common.security import require_strong_secret

JWT_SECRET = require_strong_secret("JWT_SECRET", os.getenv("JWT_SECRET"))
INTERNAL_TOKEN = require_strong_secret("INTERNAL_TOKEN", os.getenv("INTERNAL_TOKEN"))
JWT_ISSUER = os.getenv("JWT_ISSUER", "risklens-auth")

UPSTREAMS = {
    "auth": os.getenv("AUTH_URL", "http://auth:8001"),
    "risk": os.getenv("RISK_URL", "http://risk:8002"),
    "ai": os.getenv("AI_URL", "http://ai:8003"),
    "audit": os.getenv("AUDIT_URL", "http://audit:8004"),
}

MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", str(1024 * 1024)))
UPSTREAM_TIMEOUT = float(os.getenv("UPSTREAM_TIMEOUT", "10"))
GENERAL_RATE_PER_MIN = int(os.getenv("GENERAL_RATE_PER_MIN", "300"))
LOGIN_RATE_PER_MIN = int(os.getenv("LOGIN_RATE_PER_MIN", "10"))
ENABLE_DOCS = os.getenv("ENABLE_DOCS", "false").lower() == "true"
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
