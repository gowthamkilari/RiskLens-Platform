import unittest

from audit_service.chain import GENESIS_HASH, compute_hash, verify_chain


def build_chain(n):
    events, prev = [], GENESIS_HASH
    for i in range(1, n + 1):
        ts = f"2026-12-07T10:00:{i:02d}.000000+00:00"
        detail = '{"n":%d}' % i
        h = compute_hash(prev, ts, "meera", "risk_created", f"risk/{i}", "risk", detail)
        events.append({"id": i, "ts": ts, "actor": "meera", "action": "risk_created",
                       "resource": f"risk/{i}", "source": "risk", "detail": detail,
                       "prev_hash": prev, "hash": h})
        prev = h
    return events


class ChainTests(unittest.TestCase):
    def test_intact_chain(self):
        self.assertEqual(verify_chain(build_chain(20)), (True, 20, None))

    def test_empty_chain_is_valid(self):
        self.assertEqual(verify_chain([]), (True, 0, None))

    def test_edited_event_is_detected(self):
        events = build_chain(10)
        events[4]["actor"] = "someone-else"
        ok, checked, bad = verify_chain(events)
        self.assertFalse(ok)
        self.assertEqual((checked, bad), (4, 5))

    def test_deleted_event_is_detected(self):
        events = build_chain(10)
        del events[3]
        ok, _, bad = verify_chain(events)
        self.assertFalse(ok)
        self.assertEqual(bad, 5)

    def test_reordered_events_are_detected(self):
        events = build_chain(6)
        events[2], events[3] = events[3], events[2]
        self.assertFalse(verify_chain(events)[0])

    def test_hash_depends_on_every_field(self):
        base = ("0" * 64, "t", "a", "act", "res", "src", "{}")
        reference = compute_hash(*base)
        for i in range(len(base)):
            changed = list(base)
            changed[i] = changed[i] + "x"
            self.assertNotEqual(reference, compute_hash(*changed))


if __name__ == "__main__":
    unittest.main()
