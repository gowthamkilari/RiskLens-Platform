import unittest

from gateway_service.policy import (ALLOWED, FORBIDDEN, NOT_FOUND, PUBLIC, clean_path,
                                    decide)


class DecisionTests(unittest.TestCase):
    def test_login_is_public(self):
        self.assertEqual(decide("POST", "auth/login", None), PUBLIC)

    def test_unknown_routes_are_not_found(self):
        self.assertEqual(decide("GET", "auth/login", None), NOT_FOUND)
        self.assertEqual(decide("GET", "risk/admin", {"admin"}), NOT_FOUND)
        self.assertEqual(decide("DELETE", "audit/events", {"admin"}), NOT_FOUND)

    def test_unauthenticated_cannot_use_protected_routes(self):
        self.assertEqual(decide("GET", "risk/risks", None), FORBIDDEN)

    def test_viewer_reads_but_cannot_write(self):
        viewer = {"viewer"}
        self.assertEqual(decide("GET", "risk/risks", viewer), ALLOWED)
        self.assertEqual(decide("GET", "risk/risks/12", viewer), ALLOWED)
        self.assertEqual(decide("POST", "risk/risks", viewer), FORBIDDEN)
        self.assertEqual(decide("POST", "risk/risks/12/controls", viewer), FORBIDDEN)

    def test_delete_is_admin_only(self):
        self.assertEqual(decide("DELETE", "risk/risks/3", {"risk_manager"}), FORBIDDEN)
        self.assertEqual(decide("DELETE", "risk/risks/3", {"admin"}), ALLOWED)

    def test_audit_trail_roles(self):
        self.assertEqual(decide("GET", "audit/events", {"auditor"}), ALLOWED)
        self.assertEqual(decide("GET", "audit/verify", {"admin"}), ALLOWED)
        self.assertEqual(decide("GET", "audit/events", {"risk_manager"}), FORBIDDEN)

    def test_model_workflow_roles(self):
        self.assertEqual(decide("POST", "ai/models", {"risk_manager"}), ALLOWED)
        self.assertEqual(decide("POST", "ai/models/4/approve", {"risk_manager"}), FORBIDDEN)
        self.assertEqual(decide("POST", "ai/models/4/approve", {"model_validator"}), ALLOWED)

    def test_user_admin(self):
        self.assertEqual(decide("GET", "auth/users", {"risk_manager"}), FORBIDDEN)
        self.assertEqual(decide("PATCH", "auth/users/meera", {"admin"}), ALLOWED)

    def test_multiple_roles_union(self):
        self.assertEqual(decide("POST", "risk/risks", {"viewer", "risk_manager"}), ALLOWED)

    def test_non_numeric_ids_do_not_match(self):
        self.assertEqual(decide("GET", "risk/risks/abc", {"admin"}), NOT_FOUND)
        self.assertEqual(decide("GET", "risk/risks/1/../2", {"admin"}), NOT_FOUND)


class PathTests(unittest.TestCase):
    def test_clean_paths(self):
        self.assertEqual(clean_path("risks/12/"), "risks/12")
        self.assertEqual(clean_path("/risks"), "risks")

    def test_rejects_traversal_and_oddities(self):
        for bad in ("../secret", "risks/../auth/users", "a//b", "a\\b", "a\x00b", "./x"):
            self.assertIsNone(clean_path(bad), bad)


if __name__ == "__main__":
    unittest.main()
