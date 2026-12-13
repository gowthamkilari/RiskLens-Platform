"""Hash chain used to make the audit log tamper-evident."""
import hashlib
import json

GENESIS_HASH = "0" * 64


def compute_hash(prev_hash: str, ts: str, actor: str, action: str,
                 resource: str, source: str, detail: str) -> str:
    material = json.dumps(
        [prev_hash, ts, actor, action, resource, source, detail],
        separators=(",", ":"), ensure_ascii=True,
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


class ChainVerifier:
    """Feed events in id order; `feed` returns False at the first broken link."""

    def __init__(self):
        self.expected_prev = GENESIS_HASH
        self.checked = 0
        self.first_invalid_id = None

    def feed(self, event: dict) -> bool:
        recomputed = compute_hash(
            event["prev_hash"], event["ts"], event["actor"], event["action"],
            event["resource"], event["source"], event["detail"],
        )
        ok = event["prev_hash"] == self.expected_prev and event["hash"] == recomputed
        if not ok:
            self.first_invalid_id = event["id"]
            return False
        self.expected_prev = event["hash"]
        self.checked += 1
        return True


def verify_chain(events) -> tuple[bool, int, int | None]:
    verifier = ChainVerifier()
    for event in events:
        if not verifier.feed(event):
            return False, verifier.checked, verifier.first_invalid_id
    return True, verifier.checked, None
