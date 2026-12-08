import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from backend import cloud, service
from backend.app import create_app
from backend.integrity import sha, verify_events


class ReleaseChecks(unittest.TestCase):
    def test_cloud_verifies_before_conditional_delete(self):
        data = b"sample"
        row = {"id": "case", "digest": sha(data), "findings": '[{"rule":"card"}]'}
        ref = {
            "bucket": "source",
            "destination": "restricted",
            "key": "private.txt",
            "etag": "v1",
            "stamp": "now",
        }
        s3 = Mock()
        s3.get_bucket_versioning.return_value = {}
        s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": dict.fromkeys(
                [
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                ],
                True,
            )
        }
        s3.get_bucket_ownership_controls.return_value = {
            "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}
        }
        s3.get_object_tagging.return_value = {
            "TagSet": [
                {"Key": k, "Value": v}
                for k, v in {"finding": "case", "rule": "card", "time": "now"}.items()
            ]
        }

        def response(value):
            return {"Body": io.BytesIO(value), "ETag": "v1"}

        with patch("backend.cloud.client", return_value=s3), patch.dict(
            os.environ, {"DLP_CONTROLLED_WRITERS": "1"}
        ):
            s3.get_object.side_effect = [response(data), response(b"corrupt")]
            with self.assertRaises(ValueError):
                cloud.contain(ref, row)
            s3.delete_object.assert_not_called()
            s3.get_object.side_effect = [response(data), response(data)]
            cloud.contain(ref, row)
            s3.delete_object.assert_called_once_with(
                Bucket="source", Key="private.txt", IfMatch="v1"
            )
            s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
            with self.assertRaises(ValueError):
                cloud.contain(ref, row)
            self.assertEqual(s3.delete_object.call_count, 1)

    def test_restore_private_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source-instance"
            create_app(root)
            data = b"test 4111 1111 1111 1111"
            service.store(root / "source" / "sample.txt", data)
            self.assertEqual(service.scan(root)["counts"]["flagged"], 1)
            with service.database(root) as db:
                head = verify_events(db)["head"]
            restored = Path(directory) / "restored"
            shutil.copytree(root, restored)
            create_app(restored)
            with service.database(restored) as db:
                self.assertTrue(verify_events(db, head)["valid"])
                row = db.execute(
                    "SELECT * FROM objects WHERE state='quarantined'"
                ).fetchone()
            self.assertEqual(
                sha((restored / "quarantine" / row["id"]).read_bytes()), sha(data)
            )

    def test_authorization_uses_verified_claims_and_endpoint_role(self):
        import time

        try:
            import jwt
            from cryptography.hazmat.primitives.asymmetric import rsa
        except ImportError:
            self.skipTest(
                "Cloud authentication dependencies are installed in the AWS profile"
            )
        from types import SimpleNamespace

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = dict(
            sub="tester",
            iss="https://issuer.invalid",
            aud="dlp",
            roles=["auditor"],
            exp=int(time.time()) + 60,
        )
        token = jwt.encode(claims, key, algorithm="RS256")
        env = dict(
            DLP_OIDC_ISSUER=claims["iss"],
            DLP_JWKS_URL="https://issuer.invalid/keys",
            DLP_AUDIENCE="dlp",
        )
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, env), patch(
            "backend.access.keys"
        ) as keys:
            keys.return_value.get_signing_key_from_jwt.return_value = SimpleNamespace(
                key=key.public_key()
            )
            api = create_app(root).test_client()
            headers = {"Authorization": "Bearer " + token, "X-DLP-Request": "1"}
            self.assertEqual(api.get("/api/runs", headers=headers).status_code, 200)
            self.assertEqual(
                api.post("/api/runs", json={}, headers=headers).status_code, 403
            )
            self.assertEqual(
                api.get(
                    "/api/runs", headers={"Authorization": "Bearer invalid"}
                ).status_code,
                401,
            )
