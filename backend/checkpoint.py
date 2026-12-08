import os
from .integrity import verify_events, canonical


def publish(db, bucket):
    from .cloud import client
    import uuid

    if bucket in {
        os.environ.get("DLP_S3_BUCKET"),
        os.environ.get("DLP_QUARANTINE_BUCKET"),
    }:
        raise ValueError("Use a separate, access-controlled checkpoint bucket.")
    verified = verify_events(db)
    if not verified["valid"]:
        raise ValueError("Cannot checkpoint a broken audit chain.")
    key = f"checkpoints/{verified['event_count']:020d}-{uuid.uuid4().hex}.json"
    client().put_object(
        Bucket=bucket,
        Key=key,
        Body=canonical(verified).encode(),
        IfNoneMatch="*",
        ContentType="application/json",
        ServerSideEncryption="AES256",
    )
    return key
