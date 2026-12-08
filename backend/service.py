import contextlib
import fcntl
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .detection import BUILTINS, LIMIT, ROOT, SUPPORTED_SUFFIXES, validate
from . import cloud
from .integrity import GENESIS, canonical, event_hash, sha


def now():
    return datetime.now(timezone.utc).isoformat()


def init(app):
    root = Path(app.config["DLP_ROOT"]).resolve()
    for path in (
        root,
        *(root / name for name in ("source", "quarantine", "released", "work")),
    ):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    app.config["DLP_ROOT"] = root
    with database(root) as db:
        db.executescript("""
          CREATE TABLE IF NOT EXISTS policies (revision INTEGER PRIMARY KEY, rules TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, revision INTEGER, started TEXT, status TEXT, counts TEXT);
          CREATE TABLE IF NOT EXISTS objects (
            id TEXT PRIMARY KEY, source TEXT NOT NULL, digest TEXT NOT NULL, revision INTEGER NOT NULL,
            state TEXT NOT NULL, findings TEXT NOT NULL, partial INTEGER NOT NULL, run TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1, reason TEXT);
          CREATE TABLE IF NOT EXISTS cloud_objects (id TEXT PRIMARY KEY, bucket TEXT, key TEXT, etag TEXT, destination TEXT, stamp TEXT);
          CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, record TEXT NOT NULL, hash TEXT NOT NULL);
        """)
        db.execute("BEGIN IMMEDIATE")
        if "mode" not in {
            column["name"] for column in db.execute("PRAGMA table_info(runs)")
        }:
            db.execute(
                "ALTER TABLE runs ADD COLUMN mode TEXT NOT NULL DEFAULT 'enforce'"
            )
        db.execute(
            "INSERT OR IGNORE INTO policies VALUES (1, ?)", (canonical(BUILTINS),)
        )


@contextlib.contextmanager
def database(root):
    connection = sqlite3.connect(root / "state.sqlite3", timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


@contextlib.contextmanager
def lock(root):
    with (root / "operator.lock").open("a") as file:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            fcntl.flock(file, fcntl.LOCK_UN)


def audit(db, action, actor, **details):
    if actor == "operator":
        from flask import g, has_request_context

        if has_request_context():
            actor = getattr(g, "audit_actor", actor)
    prior = db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    record = canonical(dict(action=action, actor=actor, time=now(), **details))
    digest = event_hash(prior[0] if prior else GENESIS, record)
    db.execute("INSERT INTO events(record, hash) VALUES (?, ?)", (record, digest))


def policy(db, revision=None):
    if revision is None:
        row = db.execute(
            "SELECT * FROM policies ORDER BY revision DESC LIMIT 1"
        ).fetchone()
    else:
        row = db.execute(
            "SELECT * FROM policies WHERE revision=?", (revision,)
        ).fetchone()
    if row is None:
        raise LookupError("Policy revision not found.")
    return dict(
        revision=row["revision"], schema_version=1, rules=json.loads(row["rules"])
    )


def policy_history(db):
    return [
        dict(revision=row["revision"], rule_count=len(json.loads(row["rules"])))
        for row in db.execute("SELECT * FROM policies ORDER BY revision DESC LIMIT 100")
    ]


def write_policy(db, rules, expected, restored_from=None):
    current = policy(db)["revision"]
    if str(current) != expected:
        raise FileExistsError("Policy changed. Reload the current revision.")
    revision = current + 1
    encoded = canonical(rules)
    db.execute("INSERT INTO policies VALUES (?, ?)", (revision, encoded))
    details = {} if restored_from is None else {"restored_from": restored_from}
    action = "policy_published" if restored_from is None else "policy_restored"
    audit(
        db,
        action,
        "operator",
        revision=revision,
        digest=sha(encoded.encode()),
        **details,
    )
    return policy(db, revision)


def publish(root, body, expected):
    if not isinstance(body, dict) or body.get("schema_version") != 1:
        raise ValueError("Expected schema version 1.")
    rules = body.get("rules")
    validate(rules)
    with database(root) as db:
        db.execute("BEGIN IMMEDIATE")
        return write_policy(db, rules, expected)


def restore_policy(root, revision, expected):
    with database(root) as db:
        db.execute("BEGIN IMMEDIATE")
        snapshot = policy(db, revision)
        validate(snapshot["rules"])
        return write_policy(db, snapshot["rules"], expected, restored_from=revision)


def store(path, data):
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError("Destination verification failed.")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
            os.link(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def inspected(root, name, data, rules):
    with tempfile.TemporaryDirectory(dir=root / "work") as directory:
        temp = Path(directory)
        (temp / "input").write_bytes(data)
        (temp / "rules").write_text(canonical(rules))
        safe_name = "document" + Path(name).suffix
        subprocess.run(
            [
                sys.executable,
                "-m",
                "backend.worker",
                safe_name,
                str(temp / "input"),
                str(temp / "rules"),
                str(temp / "result"),
            ],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=True,
        )
        return json.loads((temp / "result").read_text())


def sources(root):
    bucket = os.environ.get("DLP_S3_BUCKET")
    if bucket:
        import boto3

        client = boto3.client("s3")
        for page in client.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=os.environ.get("DLP_S3_PREFIX", "")
        ):
            for obj in page.get("Contents", []):
                key = obj["Key"]

                def read(key=key, etag=obj["ETag"]):
                    body = client.get_object(Bucket=bucket, Key=key, IfMatch=etag)[
                        "Body"
                    ]
                    try:
                        return body.read(LIMIT + 1)
                    finally:
                        body.close()

                destination = os.environ.get("DLP_QUARANTINE_BUCKET")
                ref = (
                    dict(
                        bucket=bucket,
                        key=key,
                        etag=obj["ETag"],
                        destination=destination,
                    )
                    if destination
                    else None
                )
                yield f"{bucket}/{key}", key, obj["Size"], read, ref
    else:
        for path in sorted((root / "source").iterdir()):
            if (
                path.is_file()
                and not path.is_symlink()
                and not path.name.startswith(".")
            ):

                def read(path=path):
                    with path.open("rb") as file:
                        return file.read(LIMIT + 1)

                yield path.name, path.name, path.stat().st_size, read, path


def reconcile(root, row):
    with database(root) as db:
        ref = db.execute(
            "SELECT * FROM cloud_objects WHERE id=?", (row["id"],)
        ).fetchone()
    if ref:
        cloud.contain(ref, row)
    else:
        path = root / "source" / row["source"]
        destination = root / "quarantine" / row["id"]
        if path.exists():
            data = path.read_bytes()
            if sha(data) != row["digest"]:
                raise ValueError("Source changed before containment.")
            store(destination, data)
        if not destination.exists() or sha(destination.read_bytes()) != row["digest"]:
            raise ValueError("Destination verification failed.")
        path.unlink(missing_ok=True)
    with database(root) as db:
        db.execute("UPDATE objects SET state='quarantined' WHERE id=?", (row["id"],))
        audit(
            db,
            "quarantined",
            "scanner",
            object=row["id"],
            run=row["run"],
            digest=row["digest"],
        )


def record_inspection(
    root, run, revision, source, object_id, digest, result, local_path
):
    findings = result["findings"]
    partial = result["partial"]
    if findings:
        state = "pending" if local_path else "reported"
    else:
        state = "partial" if partial else "clean"
    with database(root) as db:
        db.execute(
            """
            INSERT INTO objects (id, source, digest, revision, state, findings, partial, run)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                object_id,
                source,
                digest,
                revision,
                state,
                canonical(findings),
                partial,
                run,
            ),
        )
        if isinstance(local_path, dict):
            db.execute(
                "INSERT INTO cloud_objects VALUES (?, ?, ?, ?, ?, ?)",
                (
                    object_id,
                    local_path["bucket"],
                    local_path["key"],
                    local_path["etag"],
                    local_path["destination"],
                    now(),
                ),
            )
        audit(
            db,
            "inspected",
            "scanner",
            object=object_id,
            run=run,
            digest=digest,
            revision=revision,
            state=state,
            findings=len(findings),
        )
        row = db.execute("SELECT * FROM objects WHERE id=?", (object_id,)).fetchone()
    if state == "pending":
        reconcile(root, row)


def scan(root, *, dry_run=False):
    mode = (
        "dry_run"
        if dry_run
        else (
            "report_only"
            if os.environ.get("DLP_S3_BUCKET")
            and not os.environ.get("DLP_QUARANTINE_BUCKET")
            else "enforce"
        )
    )
    run = uuid.uuid4().hex
    counts = dict(
        listed=0, inspected=0, flagged=0, skipped=0, failed=0, cached=0, partial=0
    )
    with lock(root):
        with database(root) as db:
            snapshot = policy(db)
            db.execute("UPDATE runs SET status='interrupted' WHERE status='running'")
            db.execute(
                "INSERT INTO runs (id, revision, started, status, counts, mode) VALUES (?, ?, ?, ?, ?, ?)",
                (run, snapshot["revision"], now(), "running", canonical(counts), mode),
            )
            pending = []
            if mode == "enforce":
                pending = db.execute(
                    """SELECT o.* FROM objects o LEFT JOIN cloud_objects c ON o.id=c.id
                       WHERE state='pending' AND ((c.id IS NULL AND ? IS NULL) OR (c.bucket=? AND c.destination=?))""",
                    (
                        os.environ.get("DLP_S3_BUCKET"),
                        os.environ.get("DLP_S3_BUCKET"),
                        os.environ.get("DLP_QUARANTINE_BUCKET"),
                    ),
                ).fetchall()
        status = "complete"
        try:
            for row in pending:
                try:
                    reconcile(root, row)
                except Exception:
                    counts["failed"] += 1
            for source, name, size, read, path in sources(root):
                counts["listed"] += 1
                if size > LIMIT or Path(name).suffix.lower() not in SUPPORTED_SUFFIXES:
                    counts["skipped"] += 1
                    continue
                object_id = None
                try:
                    data = read()
                    if len(data) > LIMIT:
                        counts["skipped"] += 1
                        continue
                    digest = sha(data)
                    object_id = sha(
                        canonical(
                            [
                                source,
                                digest,
                                snapshot["revision"],
                                os.environ.get("DLP_PRESIDIO", "0"),
                            ]
                        ).encode()
                    )
                    if isinstance(path, dict):
                        object_id = sha(
                            canonical(
                                [object_id, path["destination"], path["etag"]]
                            ).encode()
                        )
                    if not dry_run:
                        with database(root) as db:
                            cached = db.execute(
                                "SELECT state FROM objects WHERE id=?", (object_id,)
                            ).fetchone()
                        if cached:
                            if path and cached["state"] in {
                                "quarantined",
                                "released",
                                "deleted",
                            }:
                                # A fresh upload can have the same name and bytes as a closed case.
                                object_id = uuid.uuid4().hex
                            else:
                                counts["cached"] += 1
                                continue
                    result = inspected(root, name, data, snapshot["rules"])
                    findings, partial = result["findings"], result["partial"]
                    counts["inspected"] += 1
                    counts["partial"] += int(partial)
                    counts["flagged"] += int(bool(findings))
                    if dry_run:
                        continue
                    record_inspection(
                        root,
                        run,
                        snapshot["revision"],
                        source,
                        object_id,
                        digest,
                        result,
                        path,
                    )
                except Exception:
                    counts["failed"] += 1
                    with database(root) as db:
                        audit(
                            db,
                            "object_error",
                            "scanner",
                            object=object_id,
                            run=run,
                            reason="inspection_or_storage_failed",
                        )
            if counts["failed"]:
                status = "partial"
        except Exception:
            status = "failed"
        finally:
            with database(root) as db:
                db.execute(
                    "UPDATE runs SET status=?, counts=? WHERE id=?",
                    (status, canonical(counts), run),
                )
                audit(
                    db,
                    "scan_finished",
                    "scanner",
                    run=run,
                    status=status,
                    mode=mode,
                    counts=counts,
                )
        checkpoint_bucket = os.environ.get("DLP_CHECKPOINT_BUCKET")
        if checkpoint_bucket:
            from .checkpoint import publish as publish_checkpoint

            with database(root) as db:
                try:
                    publish_checkpoint(db, checkpoint_bucket)
                except Exception:
                    status = "failed"
                    db.execute("UPDATE runs SET status=? WHERE id=?", (status, run))
                    audit(db, "checkpoint_failed", "scanner", run=run)
    return dict(
        id=run, revision=snapshot["revision"], status=status, mode=mode, counts=counts
    )


def review(root, object_id, body):
    action, reason, version = (body.get(key) for key in ("action", "reason", "version"))
    if action not in ("release", "delete") or reason not in (
        "false_positive",
        "approved",
        "retention",
        "confirmed_sensitive",
    ):
        raise ValueError("Select a valid action and reason.")
    with lock(root), database(root) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM objects WHERE id=?", (object_id,)).fetchone()
        if row is None:
            raise LookupError("Finding not found.")
        target = "released" if action == "release" else "deleted"
        if (
            row["state"] == target
            and row["reason"] == reason
            and row["version"] == version + 1
        ):
            return dict(state=target, version=row["version"])
        if (
            row["state"] not in ("quarantined", target + "_pending")
            or row["version"] != version
        ):
            raise FileExistsError("Review state changed. Reload the finding.")
        if row["state"].endswith("_pending") and row["reason"] != reason:
            raise FileExistsError("Retry the recorded review reason.")
        db.execute(
            "UPDATE objects SET state=?, reason=? WHERE id=?",
            (target + "_pending", reason, object_id),
        )
        audit(
            db,
            "review_intent",
            "operator",
            object=object_id,
            decision=action,
            reason=reason,
        )
        db.commit()
        quarantine = root / "quarantine" / object_id
        ref = db.execute(
            "SELECT * FROM cloud_objects WHERE id=?", (object_id,)
        ).fetchone()
        if ref:
            cloud.decide(ref, row, action)
        elif action == "release":
            data = quarantine.read_bytes()
            if sha(data) != row["digest"]:
                raise ValueError("Quarantine hash verification failed.")
            store(root / "released" / object_id, data)
        else:
            if quarantine.exists() and sha(quarantine.read_bytes()) != row["digest"]:
                raise ValueError("Quarantine hash verification failed.")
            quarantine.unlink(missing_ok=True)
        db.execute(
            "UPDATE objects SET state=?, version=version+1 WHERE id=?",
            (target, object_id),
        )
        audit(
            db,
            target,
            "operator",
            object=object_id,
            digest=row["digest"],
            reason=reason,
        )
        return dict(state=target, version=version + 1)
