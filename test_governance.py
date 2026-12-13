import unittest

import numpy as np

from ai_service.governance import (approval_blockers, disparate_impact, evaluate,
                                   population_stability_index, risk_tier)


class TierTests(unittest.TestCase):
    def test_tiers(self):
        self.assertEqual(risk_tier(True, 3, 3, True), "high")
        self.assertEqual(risk_tier(True, 2, 2, False), "medium")
        self.assertEqual(risk_tier(False, 1, 1, False), "low")
        self.assertEqual(risk_tier(False, 3, 3, True), "high")


class PsiTests(unittest.TestCase):
    def setUp(self):
        self.rng = np.random.default_rng(42)
        self.base = self.rng.normal(0, 1, 5000)

    def test_same_distribution_is_stable(self):
        again = self.rng.normal(0, 1, 5000)
        self.assertLess(population_stability_index(self.base, again), 0.1)

    def test_shifted_distribution_is_flagged(self):
        shifted = self.rng.normal(1.5, 1, 5000)
        self.assertGreater(population_stability_index(self.base, shifted), 0.25)

    def test_identical_samples_give_zero(self):
        self.assertAlmostEqual(population_stability_index(self.base, self.base), 0.0, places=6)

    def test_input_validation(self):
        with self.assertRaises(ValueError):
            population_stability_index([1.0] * 10, [1.0] * 10)
        with self.assertRaises(ValueError):
            population_stability_index([5.0] * 100, [5.0] * 100)
        with self.assertRaises(ValueError):
            population_stability_index(list(self.base[:50]) + [float("nan")], list(self.base[:60]))


class FairnessTests(unittest.TestCase):
    def test_ratio(self):
        ratio, low, high = disparate_impact({"a": (50, 100), "b": (30, 100)})
        self.assertAlmostEqual(ratio, 0.6)
        self.assertEqual((low, high), ("b", "a"))

    def test_not_computable(self):
        self.assertIsNone(disparate_impact({"a": (0, 100), "b": (0, 100)}))
        self.assertIsNone(disparate_impact({"a": (5, 10)}))


class EvaluateTests(unittest.TestCase):
    def setUp(self):
        rng = np.random.default_rng(1)
        self.base = list(rng.normal(0, 1, 2000))
        self.same = list(rng.normal(0, 1, 2000))
        self.shifted = list(rng.normal(2, 1, 2000))

    def test_clean_pass(self):
        out = evaluate(baseline=self.base, current=self.same,
                       groups={"a": (48, 100), "b": (45, 100)},
                       metric={"name": "auroc", "value": 0.82, "threshold": 0.75})
        self.assertEqual(out["result"], "pass")
        self.assertEqual(len(out["findings"]), 3)

    def test_any_fail_fails_overall(self):
        out = evaluate(baseline=self.base, current=self.shifted)
        self.assertEqual(out["result"], "fail")
        out = evaluate(groups={"a": (80, 100), "b": (40, 100)})
        self.assertEqual(out["result"], "fail")
        out = evaluate(metric={"name": "auroc", "value": 0.6, "threshold": 0.75})
        self.assertEqual(out["result"], "fail")

    def test_lower_is_better_metric(self):
        out = evaluate(metric={"name": "rmse", "value": 0.4, "threshold": 0.5,
                               "higher_is_better": False})
        self.assertEqual(out["result"], "pass")

    def test_no_checks_is_an_error(self):
        with self.assertRaises(ValueError):
            evaluate()


class ApprovalTests(unittest.TestCase):
    def test_needs_validation(self):
        self.assertTrue(approval_blockers("low", None, "a", "b"))

    def test_failed_validation_blocks(self):
        self.assertTrue(approval_blockers("low", "fail", "a", "b"))

    def test_high_tier_needs_clean_pass(self):
        self.assertTrue(approval_blockers("high", "review", "a", "b"))
        self.assertEqual(approval_blockers("medium", "review", "a", "b"), [])

    def test_maker_checker(self):
        self.assertTrue(approval_blockers("low", "pass", "meera", "meera"))
        self.assertEqual(approval_blockers("low", "pass", "meera", "ravi"), [])


if __name__ == "__main__":
    unittest.main()
