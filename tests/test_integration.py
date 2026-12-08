import io
import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from backend.app import create_app
from backend import service

HEADERS = {"X-DLP-Request": "1"}


class Workflow(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.api = create_app(self.root).test_client()

    def post(self, url, payload=None, **headers):
        return self.api.post("/api/" + url, json=payload, headers=HEADERS | headers)

    def upload(self, raw, name):
        response = self.api.post(
            "/api/objects", data={"file": (io.BytesIO(raw), name)}, headers=HEADERS
        )
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        return self.root / "source" / response.json["id"]

    def test_dashboard_publish_scan_review_and_audit(self):
        index = self.api.get("/")
        self.assertEqual(index.status_code, 200)
        self.assertIn(b"/assets/", index.data)
        index.close()
        policy = self.api.get("/api/policies/current").json
        policy["rules"].append(
            dict(
                id="custom-" + str(uuid.uuid4()),
                name="Employee",
                pattern="EMP-[0-9]{6}",
                validator="format",
            )
        )
        self.assertEqual(
            self.post("policies/current", policy, **{"If-Match": "1"}).status_code, 201
        )
        self.assertEqual(
            self.post("policies/current", policy, **{"If-Match": "1"}).status_code, 409
        )
        data = b"employee,department\nEMP-123456,Tech"
        source = self.upload(data, "records.csv")
        clean = self.upload(b"plain inventory", "clean.txt")
        run = self.post("runs", {}).json
        self.assertEqual(run["revision"], 2)
        self.assertEqual(run["counts"]["flagged"], 1)
        self.assertFalse(source.exists())
        self.assertTrue(clean.exists())
        self.assertEqual(self.post("runs", {}).json["counts"]["cached"], 1)
        (finding,) = self.api.get("/api/findings").json
        self.assertNotIn("EMP-123456", json.dumps(finding))
        item = finding["id"]
        self.assertEqual((self.root / "quarantine" / item).read_bytes(), data)
        payload = {"action": "release", "reason": "approved", "version": 1}
        self.assertEqual(
            self.post("findings/" + item + "/decisions", payload).json["state"],
            "released",
        )
        self.assertEqual(
            self.post("findings/" + item + "/decisions", payload).json["version"], 2
        )
        self.assertEqual((self.root / "released" / item).read_bytes(), data)
        with service.database(self.root) as db:
            digest = "0" * 64
            for row in db.execute("SELECT * FROM events ORDER BY seq"):
                digest = service.sha((digest + row["record"]).encode())
                self.assertEqual(digest, row["hash"])

    def test_bad_json_is_not_clean_and_policy_changes_trigger_scan(self):
        self.upload(b"{broken", "record.json")
        self.upload(b"safe content", "valid.txt")
        run = self.post("runs", {}).json
        self.assertEqual(run["counts"]["failed"], 1)
        self.assertEqual(run["status"], "partial")
        self.assertEqual(self.post("runs", {}).json["counts"]["cached"], 1)
        policy = self.api.get("/api/policies/current").json
        policy["rules"].pop()
        self.assertEqual(
            self.post("policies/current", policy, **{"If-Match": "1"}).status_code, 201
        )
        self.assertEqual(self.post("runs", {}).json["counts"]["cached"], 0)

    def test_failed_quarantine_keeps_source_and_retry_recovers(self):
        malicious = b"test card 4111 1111 1111 1111"
        source = self.upload(malicious, "record.txt")
        with patch("backend.service.store", side_effect=OSError("injected fault")):
            self.assertEqual(self.post("runs", {}).json["status"], "partial")
        self.assertTrue(source.exists())
        (finding,) = self.api.get("/api/findings").json
        destination = self.root / "quarantine" / finding["id"]
        destination.write_bytes(b"corrupt")
        self.assertEqual(self.post("runs", {}).json["status"], "partial")
        self.assertEqual(source.read_bytes(), malicious)
        destination.unlink()
        self.assertEqual(self.post("runs", {}).json["status"], "complete")
        self.assertFalse(source.exists())
        self.assertEqual(destination.read_bytes(), malicious)
        self.assertEqual(
            self.post(
                "findings/" + finding["id"] + "/decisions",
                {"action": "delete", "reason": "retention", "version": 1},
            ).json["state"],
            "deleted",
        )
        self.assertFalse(destination.exists())

    def test_dry_run_keeps_source_and_does_not_prime_enforcement_cache(self):
        source = self.upload(b"4111 1111 1111 1111", "card.txt")
        result = self.post("runs", {"dry_run": True}).json
        self.assertEqual(result["mode"], "dry_run")
        self.assertEqual(result["counts"]["flagged"], 1)
        self.assertTrue(source.exists())
        self.assertEqual(self.api.get("/api/findings").json, [])
        self.assertEqual(self.post("runs", {"dry_run": "true"}).status_code, 400)
        result = self.post("runs", {}).json
        self.assertEqual(result["counts"]["cached"], 0)
        self.assertFalse(source.exists())

    def test_restore_appends_a_revision_and_rejects_stale_update(self):
        initial = self.api.get("/api/policies/current").json
        edited = initial | {"rules": initial["rules"][:1]}
        self.assertEqual(
            self.post("policies/current", edited, **{"If-Match": "1"}).status_code, 201
        )
        stale = self.post("policies/1/restore", {}, **{"If-Match": "1"})
        self.assertEqual(stale.status_code, 409)
        restored = self.post("policies/1/restore", {}, **{"If-Match": "2"})
        self.assertEqual(restored.json["revision"], 3)
        self.assertEqual(restored.json["rules"], initial["rules"])
        history = self.api.get("/api/policies/history").json
        self.assertEqual([entry["revision"] for entry in history], [3, 2, 1])

    def test_audit_verifier_detects_modified_event_and_truncated_checkpoint(self):
        from backend.integrity import verify_events

        self.post("runs", {"dry_run": True})
        self.post("runs", {"dry_run": True})
        verified = self.api.get("/api/audit/verify").json
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["event_count"], 2)
        with service.database(self.root) as db:
            db.execute("DELETE FROM events WHERE seq=2")
            self.assertFalse(verify_events(db, verified["head"])["valid"])
            db.execute("UPDATE events SET record=? WHERE seq=1", ("{}",))
        invalid = self.api.get("/api/audit/verify").json
        self.assertFalse(invalid["valid"])
        self.assertEqual(invalid["first_invalid"], 1)
