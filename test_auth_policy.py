import unittest

from auth_service.policy import (LOCK_SECONDS, MAX_FAILED_ATTEMPTS, invalid_roles,
                                 is_locked, password_problems, register_failure)


class PasswordPolicyTests(unittest.TestCase):
    def test_accepts_good_password(self):
        self.assertEqual(password_problems("Audit-Trail-2026", "meera"), [])

    def test_rejects_short_and_simple(self):
        self.assertTrue(password_problems("short1"))
        self.assertTrue(password_problems("onlylettersnodigits"))
        self.assertTrue(password_problems("123456789012345"))

    def test_rejects_username_inside_password(self):
        self.assertTrue(password_problems("meera-password-99", "meera"))


class LockoutTests(unittest.TestCase):
    def test_locks_on_fifth_failure(self):
        count, locked_until = 0, None
        for i in range(MAX_FAILED_ATTEMPTS - 1):
            count, locked_until = register_failure(count, 1000.0)
            self.assertIsNone(locked_until)
            self.assertEqual(count, i + 1)
        count, locked_until = register_failure(count, 1000.0)
        self.assertEqual(locked_until, 1000.0 + LOCK_SECONDS)
        self.assertEqual(count, 0)

    def test_is_locked(self):
        self.assertTrue(is_locked(2000.0, 1500.0))
        self.assertFalse(is_locked(2000.0, 2000.0))
        self.assertFalse(is_locked(None, 1500.0))


class RoleTests(unittest.TestCase):
    def test_invalid_roles(self):
        self.assertEqual(invalid_roles(["admin", "viewer"]), [])
        self.assertEqual(invalid_roles(["admin", "superuser", "root"]), ["root", "superuser"])


if __name__ == "__main__":
    unittest.main()
