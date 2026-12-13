import os

from rl_common.security import require_strong_secret

DATABASE_URL = os.environ["DATABASE_URL"]
INTERNAL_TOKEN = require_strong_secret("INTERNAL_TOKEN", os.getenv("INTERNAL_TOKEN"))
ENABLE_DOCS = os.getenv("ENABLE_DOCS", "false").lower() == "true"
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
