"""Account rules: password strength, lockout and role validation."""
from rl_common.roles import ALL_ROLES

MAX_FAILED_ATTEMPTS = 5
LOCK_SECONDS = 15 * 60
MIN_PASSWORD_LENGTH = 12


def password_problems(password: str, username: str = "") -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if not any(c.isalpha() for c in password):
        problems.append("must contain a letter")
    if not any(c.isdigit() for c in password):
        problems.append("must contain a digit")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems


def is_locked(locked_until: float | None, now: float) -> bool:
    return locked_until is not None and locked_until > now


def register_failure(failed_attempts: int, now: float,
                     max_attempts: int = MAX_FAILED_ATTEMPTS,
                     lock_seconds: int = LOCK_SECONDS) -> tuple[int, float | None]:
    """Returns the new failure counter and the lock expiry, if the account is now locked."""
    failed_attempts += 1
    if failed_attempts >= max_attempts:
        return 0, now + lock_seconds
    return failed_attempts, None


def invalid_roles(roles: list[str]) -> list[str]:
    return sorted(set(roles) - ALL_ROLES)
