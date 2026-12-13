import os

from rl_common.security import require_strong_secret

DATABASE_URL = os.environ["DATABASE_URL"]
INTERNAL_TOKEN = require_strong_secret("INTERNAL_TOKEN", os.getenv("INTERNAL_TOKEN"))
AUDIT_URL = os.getenv("AUDIT_URL", "http://audit:8004")
RISK_APPETITE = float(os.getenv("RISK_APPETITE", "9"))
ENABLE_DOCS = os.getenv("ENABLE_DOCS", "false").lower() == "true"
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
