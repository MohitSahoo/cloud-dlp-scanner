import hashlib
import hmac
import json

GENESIS = "0" * 64


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def event_hash(previous, record):
    return sha((previous + record).encode())


def verify_events(db, expected_head=None):
    """Check the stored chain, optionally against a separately saved head."""
    head = GENESIS
    count = 0
    for row in db.execute("SELECT seq, record, hash FROM events ORDER BY seq"):
        calculated = event_hash(head, row["record"])
        if row["seq"] != count + 1 or not hmac.compare_digest(calculated, row["hash"]):
            return dict(
                valid=False, event_count=count, head=head, first_invalid=row["seq"]
            )
        head = calculated
        count += 1
    valid = expected_head is None or hmac.compare_digest(head, expected_head)
    return dict(valid=valid, event_count=count, head=head, first_invalid=None)
