import os

from rl_common.security import require_strong_secret

DATABASE_URL = os.environ["DATABASE_URL"]
JWT_SECRET = require_strong_secret("JWT_SECRET", os.getenv("JWT_SECRET"))
INTERNAL_TOKEN = require_strong_secret("INTERNAL_TOKEN", os.getenv("INTERNAL_TOKEN"))
JWT_ISSUER = os.getenv("JWT_ISSUER", "risklens-auth")
TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "1800"))
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
AUDIT_URL = os.getenv("AUDIT_URL", "http://audit:8004")
ENABLE_DOCS = os.getenv("ENABLE_DOCS", "false").lower() == "true"
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
