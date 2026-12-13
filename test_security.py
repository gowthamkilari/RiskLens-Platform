import time
import unittest

from rl_common.ratelimit import RateLimiter
from rl_common.security import (TokenError, create_access_token, decode_access_token,
                                hash_password, require_strong_secret,
                                verify_internal_token, verify_password)

SECRET = "x" * 40


class PasswordTests(unittest.TestCase):
    def test_roundtrip(self):
        stored = hash_password("correct horse 42")
        self.assertTrue(verify_password("correct horse 42", stored))
        self.assertFalse(verify_password("correct horse 43", stored))

    def test_hashes_are_salted(self):
        self.assertNotEqual(hash_password("same-password-1"), hash_password("same-password-1"))

    def test_garbage_hash_is_rejected_not_raised(self):
        self.assertFalse(verify_password("x", "not-a-hash"))
        self.assertFalse(verify_password("x", "bcrypt$1$2$3$4$5"))


class TokenTests(unittest.TestCase):
    def make(self, **kw):
        args = dict(secret=SECRET, username="meera", user_id=7, roles=["viewer"],
                    ttl_seconds=60, issuer="risklens-auth")
        args.update(kw)
        return create_access_token(**args)

    def test_valid_token(self):
        claims = decode_access_token(self.make(), secret=SECRET, issuer="risklens-auth")
        self.assertEqual(claims["sub"], "meera")
        self.assertEqual(claims["roles"], ["viewer"])

    def test_expired_token(self):
        token = self.make(ttl_seconds=-5)
        with self.assertRaises(TokenError):
            decode_access_token(token, secret=SECRET, issuer="risklens-auth")

    def test_wrong_secret(self):
        with self.assertRaises(TokenError):
            decode_access_token(self.make(), secret="y" * 40, issuer="risklens-auth")

    def test_wrong_issuer(self):
        with self.assertRaises(TokenError):
            decode_access_token(self.make(), secret=SECRET, issuer="someone-else")

    def test_tampered_payload(self):
        head, payload, sig = self.make().split(".")
        forged = ".".join([head, payload[:-2] + "AA", sig])
        with self.assertRaises(TokenError):
            decode_access_token(forged, secret=SECRET, issuer="risklens-auth")

    def test_none_algorithm_rejected(self):
        import base64, json
        enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        now = int(time.time())
        token = enc({"alg": "none", "typ": "JWT"}) + "." + enc(
            {"sub": "x", "roles": ["admin"], "iss": "risklens-auth", "iat": now, "exp": now + 60}) + "."
        with self.assertRaises(TokenError):
            decode_access_token(token, secret=SECRET, issuer="risklens-auth")


class MiscSecurityTests(unittest.TestCase):
    def test_internal_token(self):
        self.assertTrue(verify_internal_token("abc", "abc"))
        self.assertFalse(verify_internal_token("abd", "abc"))
        self.assertFalse(verify_internal_token("", ""))

    def test_weak_secret_refused(self):
        with self.assertRaises(RuntimeError):
            require_strong_secret("JWT_SECRET", "short")
        with self.assertRaises(RuntimeError):
            require_strong_secret("JWT_SECRET", None)
        self.assertEqual(require_strong_secret("JWT_SECRET", SECRET), SECRET)


class RateLimiterTests(unittest.TestCase):
    def test_blocks_after_limit_and_recovers(self):
        now = [100.0]
        limiter = RateLimiter(3, 60, clock=lambda: now[0])
        self.assertTrue(all(limiter.check("a")[0] for _ in range(3)))
        allowed, retry = limiter.check("a")
        self.assertFalse(allowed)
        self.assertAlmostEqual(retry, 60.0)
        self.assertTrue(limiter.check("b")[0])  # other keys are independent
        now[0] += 61
        self.assertTrue(limiter.check("a")[0])

    def test_old_keys_are_pruned(self):
        now = [0.0]
        limiter = RateLimiter(5, 10, clock=lambda: now[0], max_keys=3)
        for key in "abc":
            limiter.check(key)
        now[0] += 20
        limiter.check("d")
        limiter.check("e")
        self.assertLessEqual(len(limiter._hits), 3)


if __name__ == "__main__":
    unittest.main()
