"""Password hashing, JWT helpers and the service-to-service token check."""
import base64
import hashlib
import hmac
import os
import time
import uuid

import jwt

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024

MIN_SECRET_LENGTH = 32


class TokenError(Exception):
    """Raised when a bearer token is missing, malformed, expired or forged."""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
        p=SCRYPT_P, dklen=SCRYPT_LEN, maxmem=SCRYPT_MAXMEM,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        candidate = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r),
            p=int(p), dklen=len(expected), maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, expected)


def require_strong_secret(name: str, value: str | None) -> str:
    if not value or len(value) < MIN_SECRET_LENGTH:
        raise RuntimeError(
            f"{name} must be set and at least {MIN_SECRET_LENGTH} characters long"
        )
    return value


def create_access_token(*, secret: str, username: str, user_id: int,
                        roles: list[str], ttl_seconds: int, issuer: str,
                        now: int | None = None) -> str:
    issued = int(now if now is not None else time.time())
    claims = {
        "sub": username,
        "uid": user_id,
        "roles": roles,
        "iss": issuer,
        "iat": issued,
        "exp": issued + ttl_seconds,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def decode_access_token(token: str, *, secret: str, issuer: str) -> dict:
    try:
        claims = jwt.decode(
            token, secret, algorithms=["HS256"], issuer=issuer,
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc
    if not isinstance(claims.get("roles"), list):
        raise TokenError("roles claim missing")
    return claims


def verify_internal_token(presented: str, expected: str) -> bool:
    if not presented or not expected:
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))
