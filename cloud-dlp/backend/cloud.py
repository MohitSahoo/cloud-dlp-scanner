"""Containment for dedicated, unversioned S3 buckets with controlled writers."""

import os
from urllib.parse import urlencode

from .detection import LIMIT
from .integrity import sha


def client():
    import boto3

    return boto3.client("s3")


def missing(error):
    return getattr(error, "response", {}).get("Error", {}).get("Code") in {
        "404",
        "NoSuchKey",
        "NotFound",
    }


def read(s3, bucket, key, **conditions):
    obj = s3.get_object(Bucket=bucket, Key=key, **conditions)
    try:
        data = obj["Body"].read(LIMIT + 1)
    finally:
        obj["Body"].close()
    if len(data) > LIMIT:
        raise ValueError("Object exceeds scan limit.")
    return data, obj["ETag"]


def preflight(s3, source, quarantine):
    if not source or not quarantine or source == quarantine:
        raise ValueError("Configure distinct source and quarantine buckets.")
    if os.environ.get("DLP_CONTROLLED_WRITERS") != "1":
        raise ValueError("Cloud containment requires an exclusively controlled source.")
    for bucket in (source, quarantine):
        if s3.get_bucket_versioning(Bucket=bucket).get("Status"):
            raise ValueError("Cloud containment requires unversioned buckets.")
        block = s3.get_public_access_block(Bucket=bucket)[
            "PublicAccessBlockConfiguration"
        ]
        if not all(
            block.get(k)
            for k in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        ):
            raise ValueError("Bucket must block public access.")
        if s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"][
            "Rules"
        ] != [{"ObjectOwnership": "BucketOwnerEnforced"}]:
            raise ValueError("Bucket owner enforced ownership required.")


def verified_copy(s3, bucket, key, data, digest, tags):
    if sha(data) != digest:
        raise ValueError("Input hash changed.")
    try:
        s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=data,
            IfNoneMatch="*",
            Tagging=urlencode(tags),
            ServerSideEncryption="AES256",
        )
    except Exception as error:
        if (
            getattr(error, "response", {}).get("Error", {}).get("Code")
            != "PreconditionFailed"
        ):
            raise
    copied, _ = read(s3, bucket, key)
    actual = {
        item["Key"]: item["Value"]
        for item in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    }
    if sha(copied) != digest or any(actual.get(k) != v for k, v in tags.items()):
        raise ValueError("Destination bytes or tags failed verification.")


def contain(ref, row):
    import json

    s3 = client()
    preflight(s3, ref["bucket"], ref["destination"])
    key = "quarantine/" + row["id"]
    try:
        data, _ = read(s3, ref["bucket"], ref["key"], IfMatch=ref["etag"])
    except Exception as error:
        if not missing(error):
            raise
        data, _ = read(s3, ref["destination"], key)
    tags = {
        "finding": row["id"],
        "rule": json.loads(row["findings"])[0]["rule"],
        "time": ref["stamp"],
    }
    verified_copy(s3, ref["destination"], key, data, row["digest"], tags)
    s3.delete_object(Bucket=ref["bucket"], Key=ref["key"], IfMatch=ref["etag"])


def decide(ref, row, action):
    s3 = client()
    preflight(s3, ref["bucket"], ref["destination"])
    key = "quarantine/" + row["id"]
    try:
        data, etag = read(s3, ref["destination"], key)
    except Exception as error:
        if action == "delete" and missing(error):
            return
        raise
    if sha(data) != row["digest"]:
        raise ValueError("Quarantine hash verification failed.")
    if action == "release":
        verified_copy(
            s3,
            ref["destination"],
            "released/" + row["id"],
            data,
            row["digest"],
            {"finding": row["id"]},
        )
    else:
        s3.delete_object(Bucket=ref["destination"], Key=key, IfMatch=etag)
