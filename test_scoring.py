import unittest
from datetime import date

from risk_service.scoring import (ControlView, RiskView, csv_safe, find_gaps,
                                  inherent_score, rating, residual_score)

TODAY = date(2026, 12, 7)


def risk(**kw):
    base = dict(id=1, title="Vendor outage", owner="ops", likelihood=4, impact=5, status="open")
    base.update(kw)
    return RiskView(**base)


def control(**kw):
    base = dict(id=10, name="Failover drill", owner="it", effectiveness="effective",
                last_tested=date(2026, 11, 1), test_frequency_days=90)
    base.update(kw)
    return ControlView(**base)


def codes(gaps):
    return [g.code for g in gaps]


class ScoreTests(unittest.TestCase):
    def test_inherent_and_rating_bands(self):
        self.assertEqual(inherent_score(4, 5), 20)
        self.assertEqual([rating(s) for s in (1, 4, 5, 9, 10, 16, 17, 25)],
                         ["low", "low", "medium", "medium", "high", "high", "critical", "critical"])

    def test_residual_with_controls(self):
        self.assertEqual(residual_score(20, []), 20.0)
        self.assertEqual(residual_score(20, ["effective"]), 8.0)
        self.assertEqual(residual_score(20, ["partially_effective"]), 14.0)
        self.assertEqual(residual_score(20, ["effective", "partially_effective"]), 5.6)
        self.assertEqual(residual_score(20, ["ineffective", "untested"]), 20.0)


class GapTests(unittest.TestCase):
    def test_closed_risk_has_no_gaps(self):
        self.assertEqual(find_gaps(risk(status="closed"), [], TODAY), [])

    def test_high_risk_without_controls(self):
        found = codes(find_gaps(risk(), [], TODAY))
        self.assertIn("NO_CONTROL", found)
        self.assertIn("ABOVE_APPETITE", found)

    def test_low_risk_without_controls_is_fine(self):
        self.assertEqual(find_gaps(risk(likelihood=1, impact=2), [], TODAY), [])

    def test_weak_controls_flagged(self):
        found = codes(find_gaps(risk(), [control(effectiveness="ineffective")], TODAY))
        self.assertIn("WEAK_CONTROLS", found)

    def test_effective_control_brings_residual_under_appetite(self):
        self.assertEqual(find_gaps(risk(), [control()], TODAY), [])

    def test_accepted_risk_skips_appetite_gap(self):
        found = codes(find_gaps(risk(status="accepted"), [], TODAY))
        self.assertNotIn("ABOVE_APPETITE", found)

    def test_overdue_and_never_tested(self):
        overdue = control(last_tested=date(2026, 6, 1))
        never = control(id=11, last_tested=None)
        found = find_gaps(risk(), [overdue, never], TODAY)
        self.assertIn("TEST_OVERDUE", codes(found))
        self.assertIn("NEVER_TESTED", codes(found))

    def test_missing_owners(self):
        found = codes(find_gaps(risk(owner=" "), [control(owner=None)], TODAY))
        self.assertIn("RISK_NO_OWNER", found)
        self.assertIn("CONTROL_NO_OWNER", found)

    def test_sorted_by_severity(self):
        gaps = find_gaps(risk(owner=None), [], TODAY)
        order = [g.severity for g in gaps]
        self.assertEqual(order, sorted(order, key={"high": 0, "medium": 1, "low": 2}.get))


class CsvTests(unittest.TestCase):
    def test_formula_cells_are_neutralised(self):
        self.assertEqual(csv_safe("=SUM(A1:A9)"), "'=SUM(A1:A9)")
        self.assertEqual(csv_safe("@cmd"), "'@cmd")
        self.assertEqual(csv_safe("normal text"), "normal text")
        self.assertEqual(csv_safe(None), "")
        self.assertEqual(csv_safe(12), "12")


if __name__ == "__main__":
    unittest.main()
