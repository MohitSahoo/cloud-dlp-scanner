import hmac
import json
import os
import uuid
from collections import Counter
from pathlib import Path
from werkzeug.exceptions import HTTPException

from flask import Flask, Response, jsonify, request, send_from_directory

from . import service
from .detection import LIMIT, ROOT, SUPPORTED_SUFFIXES, analyze, validate
from .integrity import verify_events


def create_app(root=None):
    if os.environ.get("DLP_QUARANTINE_BUCKET") and not os.environ.get("DLP_S3_BUCKET"):
        raise ValueError("Set the source bucket when enabling cloud quarantine.")
    assets = ROOT / "frontend/dist"
    app = Flask(__name__)
    app.config.update(
        DLP_ROOT=root or os.environ.get("DLP_DATA", ROOT / "data"),
        MAX_CONTENT_LENGTH=LIMIT + 65536,
    )
    service.init(app)
    root = app.config["DLP_ROOT"]

    @app.before_request
    def authenticate():
        password = os.environ.get("DLP_PASSWORD")
        issuer = os.environ.get("DLP_OIDC_ISSUER")
        if issuer:
            from .access import authorize

            denial = authorize(issuer)
            if denial:
                return denial
        elif password:
            auth = request.authorization
            if (
                not auth
                or auth.username != "operator"
                or not hmac.compare_digest(
                    (auth.password or "").encode(), password.encode()
                )
            ):
                return Response(
                    "Authentication required",
                    401,
                    {"WWW-Authenticate": 'Basic realm="Cloud DLP"'},
                )
        elif request.remote_addr not in ("127.0.0.1", "::1"):
            return jsonify(error="Configure DLP_PASSWORD for remote access."), 403
        if request.method == "POST" and request.headers.get("X-DLP-Request") != "1":
            return jsonify(error="Required request header is missing."), 403

    @app.errorhandler(ValueError)
    def invalid(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(FileExistsError)
    @app.errorhandler(BlockingIOError)
    def conflict(error):
        return jsonify(
            error="Another operation is active or the requested revision changed."
        ), 409

    @app.errorhandler(TimeoutError)
    def timed_out(error):
        return jsonify(error="Regex evaluation timed out."), 422

    @app.errorhandler(LookupError)
    def missing(error):
        return jsonify(error=str(error)), 404

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    def body():
        value = request.get_json()
        if not isinstance(value, dict):
            raise ValueError("Expected JSON object.")
        return value

    @app.get("/")
    def index():
        return send_from_directory(assets, "index.html")

    @app.get("/assets/<path:name>")
    def serve_asset(name):
        return send_from_directory(assets / "assets", name)

    @app.route("/api/policies/current", methods=["GET", "POST"])
    def current_policy():
        if request.method == "POST":
            return jsonify(
                service.publish(
                    root, body(), request.headers.get("If-Match", "").strip('"')
                )
            ), 201
        with service.database(root) as db:
            return jsonify(service.policy(db))

    @app.get("/api/policies/history")
    def policy_history():
        with service.database(root) as db:
            return jsonify(service.policy_history(db))

    @app.post("/api/policies/<int:revision>/restore")
    def restore_policy(revision):
        expected = request.headers.get("If-Match", "").strip('"')
        return jsonify(service.restore_policy(root, revision, expected)), 201

    @app.get("/api/audit/verify")
    def audit_integrity():
        with service.database(root) as db:
            return jsonify(verify_events(db))

    @app.post("/api/policies/preview")
    def preview():
        data = body()
        sample = data.get("sample")
        if not isinstance(sample, str) or not sample.strip() or len(sample) > 4096:
            raise ValueError("Enter 1–4096 characters of synthetic text.")
        rules = data.get("rules")
        validate(rules)
        counts = Counter(hit["rule"] for hit in analyze([("preview", sample)], rules))
        return jsonify(
            matches=[
                dict(name=rule["name"], count=counts[rule["id"]])
                for rule in rules
                if counts[rule["id"]]
            ]
        )

    @app.post("/api/objects")
    def upload():
        if os.environ.get("DLP_S3_BUCKET"):
            raise ValueError("Upload files directly to the configured S3 source.")
        file = request.files.get("file")
        suffix = Path(file.filename or "").suffix.lower() if file else ""
        if suffix not in SUPPORTED_SUFFIXES:
            raise ValueError("Choose a TXT, CSV, JSON, PDF or DOCX file.")
        data = file.stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("File exceeds 10 MiB.")
        name = uuid.uuid4().hex + suffix
        with service.lock(root):
            service.store(root / "source" / name, data)
        return jsonify(id=name), 201

    @app.route("/api/runs", methods=["GET", "POST"])
    def runs():
        if request.method == "POST":
            data = body()
            dry_run = data.get("dry_run", False)
            if type(dry_run) is not bool:
                raise ValueError("dry_run must be a boolean.")
            return jsonify(service.scan(root, dry_run=dry_run)), 201
        with service.database(root) as db:
            return jsonify(
                [
                    dict(row) | {"counts": json.loads(row["counts"])}
                    for row in db.execute(
                        "SELECT * FROM runs ORDER BY started DESC LIMIT 100"
                    )
                ]
            )

    @app.get("/api/findings")
    def findings():
        with service.database(root) as db:
            offset = request.args.get("offset", 0, type=int)
            if offset < 0:
                raise ValueError("Offset must be nonnegative.")
            conditions = ["o.findings != '[]'"]
            params = []
            for field, condition in {
                "state": "o.state=?",
                "run": "o.run=?",
                "since": "r.started>=?",
                "rule": "EXISTS (SELECT 1 FROM json_each(o.findings) f WHERE json_extract(f.value,'$.rule')=?)",
            }.items():
                if request.args.get(field):
                    conditions.append(condition)
                    params.append(request.args[field])
            rows = db.execute(
                "SELECT o.* FROM objects o JOIN runs r ON o.run=r.id WHERE "
                + " AND ".join(conditions)
                + " ORDER BY o.rowid DESC LIMIT 100 OFFSET ?",
                [*params, offset],
            )
            return jsonify(
                [
                    {
                        key: row[key]
                        for key in (
                            "id",
                            "digest",
                            "state",
                            "version",
                            "run",
                            "revision",
                            "reason",
                        )
                    }
                    | {"matches": json.loads(row["findings"])}
                    for row in rows
                ]
            )

    @app.get("/api/findings/<object_id>/events")
    def events(object_id):
        with service.database(root) as db:
            return jsonify(
                [
                    json.loads(row["record"]) | {"hash": row["hash"]}
                    for row in db.execute(
                        "SELECT * FROM events WHERE json_extract(record, '$.object')=? ORDER BY seq",
                        (object_id,),
                    )
                ]
            )

    @app.post("/api/findings/<object_id>/decisions")
    def decide(object_id):
        payload = body()
        if type(payload.get("version")) is not int:
            raise ValueError("Missing case revision.")
        return jsonify(service.review(root, object_id, payload))

    return app


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["serve", "scan", "seed", "verify-audit"])
    parser.add_argument("--port", default=8000, type=int)
    parser.add_argument(
        "--dry-run", action="store_true", help="Scan without quarantining files."
    )
    parser.add_argument(
        "--expected-head", help="Compare the audit chain with a saved SHA-256 head."
    )
    args = parser.parse_args()
    if args.expected_head and (
        len(args.expected_head) != 64
        or any(char not in "0123456789abcdef" for char in args.expected_head)
    ):
        parser.error("--expected-head requires a lowercase SHA-256 digest.")
    app = create_app()
    root = app.config["DLP_ROOT"]
    if args.command == "serve":
        host = os.environ.get("DLP_BIND", "127.0.0.1")
        if host != "127.0.0.1" and not (
            os.environ.get("DLP_PASSWORD") or os.environ.get("DLP_OIDC_ISSUER")
        ):
            parser.error(
                "Configure authentication before binding an external interface."
            )
        app.run(host=host, port=args.port)
    elif args.command == "scan":
        result = service.scan(root, dry_run=args.dry_run)
        print(json.dumps(result))
        raise SystemExit(result["status"] != "complete")
    elif args.command == "verify-audit":
        with service.database(root) as db:
            result = verify_events(db, args.expected_head)
        print(json.dumps(result))
        raise SystemExit(not result["valid"])
    else:
        with service.lock(root):
            service.store(
                root / "source/demo-card.txt", b"Synthetic card: 4111 1111 1111 1111"
            )
            service.store(root / "source/demo-clean.txt", b"Inventory catalogue update")
