"""Role names shared by the gateway and the services."""

ADMIN = "admin"
RISK_MANAGER = "risk_manager"
MODEL_VALIDATOR = "model_validator"
AUDITOR = "auditor"
VIEWER = "viewer"

ALL_ROLES = frozenset({ADMIN, RISK_MANAGER, MODEL_VALIDATOR, AUDITOR, VIEWER})
