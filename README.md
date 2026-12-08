# Cloud Storage DLP

A full-stack Data Loss Prevention (DLP) scanner and operations dashboard for local directories and Amazon S3 buckets. It combines a Python/Flask backend, SQLite state and audit store, isolated multi-format document extraction, rule- and checksum-based detection (with optional Presidio/spaCy NER), verified quarantine containment, and a React + Vite administrative console.

> **Repository layout:** The application source, configuration, tests, and deployment manifests live inside [`cloud-dlp/`](cloud-dlp/). Documentation inside `cloud-dlp/` includes the [deployment handoff](cloud-dlp/deploy/README.md), [AWS EC2 hosting guide](cloud-dlp/AWS-HOSTING.md), and [product requirements](cloud-dlp/Cloud-DLP-PRD.md).

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Architecture](#architecture)
- [Repository Structure](#repository-structure)
- [Detection Rules & File Formats](#detection-rules--file-formats)
- [Quick Start (Local Demo)](#quick-start-local-demo)
- [Dashboard Workflow](#dashboard-workflow)
- [CLI Reference](#cli-reference)
- [HTTP API Reference](#http-api-reference)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [Deployment & AWS Hosting](#deployment--aws-hosting)
- [Testing & Benchmarks](#testing--benchmarks)
- [Backup, Recovery & Audit Verification](#backup-recovery--audit-verification)

---

## Key Capabilities

- **Multi-format content extraction:** Extracts text units and logical locations (page, paragraph, row/field, value index) from `.txt`, `.csv`, `.json`, `.pdf`, and `.docx` files inside a bounded subprocess worker (`30s` timeout, `10 MiB` object cap, `40 MiB` text/DOCX expansion cap).
- **Validated structured detection + optional NLP:** Ships with five built-in rules (payment cards with Luhn check, Aadhaar with Verhoeff check, Indian PAN with entity-code check, AWS access key IDs, and classic GitHub tokens), custom ASCII regex rules, and optional Microsoft Presidio + spaCy (`en_core_web_sm`) recognition for `PERSON`, `EMAIL_ADDRESS`, and `PHONE_NUMBER`.
- **Append-only versioned policies:** Browser drafts persist in `localStorage` and can be previewed in a sandboxed Web Worker before publishing. Published policies are immutable revisions in SQLite protected by optimistic concurrency (`If-Match`), and rollback appends a new revision rather than mutating history.
- **Dry-run, report-only, and verified containment modes:**
  - **Dry run:** Counts rule matches without writing findings, moving files, or priming the enforcement cache.
  - **Report-only (S3 without quarantine bucket):** Records findings without modifying source objects.
  - **Enforce (local or S3 with quarantine bucket):** Copies flagged objects using create-only writes, verifies destination SHA-256 digests (and S3 object tags), records durable intent before deleting the source, and reconciles interrupted `pending` items on the next scan.
- **Human review workflow:** Reviewers can **release** quarantined bytes to a private `released` location or **delete** them with mandatory reason codes (`approved`, `false_positive`, `retention`, `confirmed_sensitive`) and case-version locking (`version`).
- **Hash-chained audit log & external checkpoints:** Every policy change, inspection, quarantine, scan completion, and review decision is appended to a canonical JSON event log chained with SHA-256 from `GENESIS` (`"0" * 64`). Chain heads can optionally be published to a separate S3 checkpoint bucket (`IfNoneMatch="*"`) and verified offline with `verify-audit --expected-head`.
- **Access control & concurrency safety:** Loopback-only by default (`127.0.0.1`), with support for HTTP Basic Auth (`DLP_PASSWORD`, username `operator`) or OIDC RS256 JWT bearer authentication (`operator`, `policy_admin`, `reviewer`, `auditor`), `X-DLP-Request` CSRF protection on `POST` routes, nonblocking `fcntl.flock` run locking, and SQLite `BEGIN IMMEDIATE` transactions.

---

## Architecture

```mermaid
flowchart LR
    UI["React + Vite Dashboard"] -->|"/api/* (JSON + X-DLP-Request)"| API["Flask API (backend/app.py)"]
    CLI["CLI / Cron / EventBridge"] --> SVC["Scanner & Review Service (backend/service.py)"]
    API --> SVC
    SVC --> DB[("SQLite (state.sqlite3)")]
    SVC --> WRK["Isolated Extractor Worker (backend/worker.py)"]
    WRK --> DET["Regex / Checksums / Presidio (backend/detection.py)"]
    SVC -->|"Local mode"| FS["Local Storage (source, quarantine, released)"]
    SVC -->|"Cloud mode"| S3["AWS S3 Containment (backend/cloud.py)"]
    SVC -->|"Optional checkpoints"| CHK["S3 Audit Checkpoints (backend/checkpoint.py)"]
```

### Persistent State (`DLP_DATA`, default `cloud-dlp/data/`)

- `state.sqlite3` — SQLite database containing:
  - `policies`: Immutable `(revision, rules)` JSON snapshots (seeded at revision `1` from `config/builtins.json`).
  - `runs`: Scan run records (`id`, `revision`, `started`, `status`, `counts`, `mode`).
  - `objects`: Per-object scan state (`clean`, `partial`, `reported`, `pending`, `quarantined`, `released_pending`, `released`, `deleted_pending`, `deleted`), SHA-256 `digest`, `findings`, optimistic `version`, and `reason`.
  - `cloud_objects`: S3 source/destination metadata (`bucket`, `key`, `etag`, `destination`, `stamp`) used for conditional reads/deletes and crash recovery.
  - `events`: Append-only, SHA-256 hash-chained audit records (`seq`, `record`, `hash`).
- `source/` — Local files queued for scanning (when `DLP_S3_BUCKET` is not configured).
- `quarantine/` — Flagged local files moved during enforcement, keyed by opaque object ID.
- `released/` — Verified copies created when a reviewer approves a release.
- `work/` — Temporary directories used by isolated worker subprocesses.
- `operator.lock` — Nonblocking `fcntl.flock` lock preventing overlapping uploads, scans, or review mutations.

---

## Repository Structure

```text
.
├── README.md
└── cloud-dlp/
    ├── AWS-HOSTING.md                 # Single-EC2 Docker Compose + cron hosting guide
    ├── Cloud-DLP-PRD.md               # Product requirements and build specification
    ├── Dockerfile                     # Multi-stage build (Node 22 frontend + Python 3.12 + spaCy)
    ├── Makefile                       # build, verify, benchmark, and demo targets
    ├── README.md                      # Concise component README inside cloud-dlp/
    ├── compose.yaml                   # Docker Compose service definition
    ├── requirements.txt               # Core runtime dependencies (Flask, pypdf, python-docx, regex)
    ├── requirements-aws.txt           # Optional AWS/OIDC/NLP deps (boto3, presidio-analyzer, PyJWT)
    ├── .github/workflows/demo.yml     # GitHub Actions synthetic verification & scheduled scan
    ├── config/
    │   └── builtins.json              # Canonical built-in detection rules
    ├── deploy/
    │   ├── README.md                  # Deployment handoff (private demo, S3 profile, OIDC, acceptance)
    │   └── scheduler.yaml             # CloudFormation EventBridge Scheduler + SQS DLQ template
    ├── backend/
    │   ├── access.py                  # OIDC RS256 JWT validation & role enforcement
    │   ├── app.py                     # Flask app factory, API endpoints, and CLI entrypoint
    │   ├── benchmark.py               # 140-fixture accuracy regression benchmark
    │   ├── checkpoint.py              # External S3 audit chain-head checkpoint publisher
    │   ├── cloud.py                   # S3 preflight checks, verified copy, conditional delete, review
    │   ├── corpus.py                  # Synthetic document generators (TXT, CSV, JSON, PDF, DOCX)
    │   ├── detection.py               # Rule validation, format extractors, checksums, Presidio hook
    │   ├── integrity.py               # Canonical JSON serialization, SHA-256 helpers, chain verifier
    │   ├── service.py                 # Core policy, scanning, reconciliation, audit, and review logic
    │   ├── worker.py                  # Subprocess extraction & analysis entrypoint
    │   └── workload.py                # Mixed-format throughput & RSS memory benchmark
    ├── frontend/
    │   ├── index.html
    │   ├── package.json               # React 19 + Vite 8 + Node test runner
    │   ├── src/
    │   │   ├── Operations.jsx         # Scan controls, file upload, run history, findings & review UI
    │   │   ├── PolicyHistory.jsx      # Revision list and rollback controls
    │   │   ├── api.js                 # Fetch wrapper adding X-DLP-Request and If-Match headers
    │   │   ├── main.jsx               # Rule library, rule editor, Web Worker preview, policy publish
    │   │   ├── policy.js              # Client-side built-in seeds and portable regex validator
    │   │   ├── preview.js             # Browser-side preview matching & checksum checks
    │   │   ├── style.css
    │   │   └── worker.js              # Web Worker running timed regex previews
    │   └── test/
    │       └── policy.test.js         # Node unit tests for rules, checksums, and preview logic
    ├── scripts/
    │   ├── start.sh                   # One-command local setup, verify, and server launch
    │   └── verify.py                  # Isolated unittest runner (clears DLP_* env vars)
    └── tests/
        ├── test_formats.py            # DOCX, PDF, JSON, and CSV extractor tests
        ├── test_integration.py        # End-to-end API, scan, fault recovery, dry-run, audit tests
        └── test_release.py            # Mocked S3 containment, snapshot restore, OIDC RBAC tests
```

---

## Detection Rules & File Formats

### Built-in Rules (`cloud-dlp/config/builtins.json`)

| Rule ID | Name | Pattern / Scope | Validator |
|---|---|---|---|
| `card` | Payment card | 13–19 digits with optional spaces/hyphens | `luhn` checksum |
| `aadhaar` | Aadhaar | 12 digits starting `2–9`, compact or `4-4-4` grouped | `verhoeff` checksum |
| `pan` | PAN | 5 uppercase letters, 4 digits, 1 uppercase letter | `pan_entity` (`4th` char in `ABCFGHLJPT`) |
| `aws` | AWS access key ID | `\bAKIA[A-Z0-9]{16}\b` | `format` |
| `github` | GitHub classic token | `\bghp_[A-Za-z0-9]{36}\b` | `format` |

When `DLP_PRESIDIO=1` is set (and `requirements-aws.txt` + `en_core_web_sm` are installed), the scanner also runs Microsoft Presidio (`PERSON`, `EMAIL_ADDRESS`, `PHONE_NUMBER`) in English with a `0.60` score threshold.

### Custom Rules & Limits

- Up to `100` total rules per policy revision; built-in definitions cannot be modified when included.
- Custom rules use IDs formatted as `custom-<uuid>`, `validator: "format"`, unique case-folded names (`1–60` chars), and unique patterns (`1–256` printable ASCII characters).
- Portable regex subset only (literals, character classes, escaped tokens, and quantifiers); zero-width matches are rejected, and each unit match uses a `0.1s` regex engine timeout (`regex` package).

### Supported File Formats & Resource Caps

| Format | Extraction Behavior | Guardrails / Partial Coverage |
|---|---|---|
| `.txt` | Decodes UTF-8 (with optional BOM) as `"text"` | Invalid UTF-8 raises an error (recorded as failed object) |
| `.csv` | Strict `csv.reader`, preserves quoted/multiline fields (`row i, field j`) | Malformed CSV fails inspection |
| `.json` | Recursively walks dicts/lists for `str`, `int`, `float` values (`value i`) | Nesting depth capped at `40`; malformed JSON fails inspection |
| `.pdf` | Extracts text per page via `pypdf` (`page i`) | Capped at `500` pages; empty/image-only pages mark `partial=True` |
| `.docx` | Extracts body & table paragraphs via `python-docx` (`paragraph i`) | Rejects archives with `> 2000` entries or `> 40 MiB` uncompressed |

Global caps per object: `10 MiB` raw size, `40 MiB` extracted text, `10,000` findings, and `30s` worker subprocess timeout.

---

## Quick Start (Local Demo)

Requires **Python 3.12** and **Node.js 22.13+** on macOS or Linux.

```bash
cd cloud-dlp
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
npm ci --prefix frontend
make verify
make demo
```

Alternatively, use the one-command startup script from `cloud-dlp/`:

```bash
cd cloud-dlp
sh scripts/start.sh          # Verifies dependencies, builds frontend if needed, runs tests & starts server
sh scripts/start.sh --check  # Runs verification and benchmark without starting the server
```

Once running, open **http://127.0.0.1:8000**.

---

## Dashboard Workflow

1. **Test and edit detection rules:** Add a custom rule (for example `EMP-[0-9]{6}`), test synthetic text in **Test active checks** (backed by a Web Worker), or export the draft as `policy.json`.
2. **Publish & roll back policies:** Click **Publish policy** to persist a new revision to SQLite. Use **Policy history** to restore any prior revision as a new active revision; stale edits are rejected with `409 Conflict`.
3. **Upload & scan files:**
   - Run `make demo` (which seeds `demo-card.txt` and `demo-clean.txt`) or upload a `.txt`, `.csv`, `.json`, `.pdf`, or `.docx` file through **Scan runs**.
   - Click **Dry run** to count matches without moving files or writing findings.
   - Click **Run scan** to inspect files, record findings, and move flagged local files from `data/source/` to `data/quarantine/`.
4. **Review findings & verify audit trail:**
   - Filter findings by status, view per-object event timelines, and **Release to private storage** (writes a verified copy to `data/released/` while keeping the quarantine record) or **Delete from quarantine**.
   - Click **Verify audit chain** to check every sequential SHA-256 event hash and display the current chain head.

---

## CLI Reference

Run commands from inside `cloud-dlp/`:

| Command | Description |
|---|---|
| `python -m backend.app seed` | Writes synthetic `demo-card.txt` and `demo-clean.txt` into `DLP_DATA/source/`. |
| `python -m backend.app serve [--port 8000]` | Starts the Flask API and serves the compiled React UI from `frontend/dist/`. |
| `python -m backend.app scan [--dry-run]` | Runs one scan pass, prints JSON run summary, and exits nonzero if status is not `complete`. |
| `python -m backend.app verify-audit [--expected-head SHA256]` | Verifies the SQLite hash chain (and optional saved 64-hex SHA-256 head); exits nonzero if invalid. |
| `python -m backend.benchmark` | Runs the 140-fixture synthetic precision/recall/FPR benchmark. |
| `python -m backend.workload [--mib 1024]` | Measures extraction + structured detection throughput and peak RSS on a mixed-format workload. |
| `python -m scripts.verify` | Clears `DLP_*` env vars and runs all Python `unittest` suites against isolated temp directories. |

---

## HTTP API Reference

All `POST` requests require the header `X-DLP-Request: 1` (returns `403` otherwise). When `DLP_OIDC_ISSUER` is set, endpoints enforce Bearer JWT roles (`operator`, `policy_admin`, `reviewer`, `auditor`).

| Method & Path | Role (OIDC) | Description & Key Headers |
|---|---|---|
| `GET /` | Authenticated user | Serves `frontend/dist/index.html`. |
| `GET /assets/<name>` | Authenticated user | Serves built frontend static assets. |
| `GET /api/policies/current` | Any allowed role | Returns `{revision, schema_version, rules}` for the active policy. |
| `POST /api/policies/current` | `policy_admin` | Publishes a new policy revision (`201`). Requires `If-Match: <revision>` (`409` on mismatch). |
| `GET /api/policies/history` | Any allowed role | Lists up to `100` recent revisions with rule counts. |
| `POST /api/policies/<revision>/restore` | `policy_admin` | Republishes an earlier revision as a new revision (`201`). Requires `If-Match: <current_revision>`. |
| `POST /api/policies/preview` | `policy_admin` | Runs synthetic text (`1–4096` chars) against supplied `rules` on the server. |
| `POST /api/objects` | `operator` | Uploads a local file (`<= 10 MiB`, supported suffix) into `source/` (`201`). Disabled when `DLP_S3_BUCKET` is set. |
| `GET /api/runs` | Any allowed role | Lists up to `100` most recent scan runs. |
| `POST /api/runs` | `operator` | Triggers a scan (`{"dry_run": true\|false}`) (`201`, or `409` if locked). |
| `GET /api/findings` | Any allowed role | Lists findings (`100` per page). Supports `state`, `run`, `since`, `rule`, and `offset` query parameters. |
| `GET /api/findings/<object_id>/events` | Any allowed role | Returns the ordered audit timeline for a specific object. |
| `POST /api/findings/<object_id>/decisions` | `reviewer` | Applies `release` or `delete` with `reason` and optimistic `version`. |
| `GET /api/audit/verify` | Any allowed role | Verifies the full SQLite SHA-256 event chain and returns `{valid, event_count, head, first_invalid}`. |

---

## Configuration & Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `DLP_DATA` | `cloud-dlp/data` | Directory holding `state.sqlite3`, `source/`, `quarantine/`, `released/`, `work/`, and `operator.lock`. |
| `DLP_BIND` | `127.0.0.1` | Host interface for `serve`. Non-loopback binding requires `DLP_PASSWORD` or `DLP_OIDC_ISSUER`. |
| `DLP_PASSWORD` | Unset | Enables HTTP Basic Auth (username `operator`) for dashboard and API access. |
| `PORT` | `8000` | Port used by `scripts/start.sh`. |
| `DLP_PRESIDIO` | `0` | Set to `1` to enable Presidio + spaCy (`en_core_web_sm`) entity recognition (`requires requirements-aws.txt`). |
| `DLP_S3_BUCKET` | Unset | Enables S3 source discovery instead of local `source/`. |
| `DLP_S3_PREFIX` | `""` | S3 key prefix scanned under `DLP_S3_BUCKET`. |
| `DLP_QUARANTINE_BUCKET` | Unset | Enables S3 quarantine containment (requires `DLP_S3_BUCKET` and `DLP_CONTROLLED_WRITERS=1`). |
| `DLP_CONTROLLED_WRITERS` | Unset | Must be `1` to confirm exclusive writer serialization before cloud mutations/deletions. |
| `DLP_CHECKPOINT_BUCKET` | Unset | Enables external append-only audit head checkpoints (`checkpoints/<count>-<uuid>.json`) after scans. |
| `DLP_OIDC_ISSUER` | Unset | HTTPS OIDC issuer URL; activates RS256 JWT bearer verification instead of Basic Auth. |
| `DLP_JWKS_URL` | Unset | HTTPS JWKS endpoint used when `DLP_OIDC_ISSUER` is set. |
| `DLP_AUDIENCE` | Unset | Expected JWT `aud` claim when `DLP_OIDC_ISSUER` is set. |
| `DLP_ROLE_CLAIM` | `roles` | JWT claim name containing an array of role strings (`operator`, `policy_admin`, `reviewer`, `auditor`). |

---

## Deployment & AWS Hosting

- **Containerized local or single-host deployment:**
  `cloud-dlp/Dockerfile` builds the React frontend in Node 22 and packages the Python 3.12 backend with `requirements-aws.txt` and `en_core_web_sm` (`DLP_PRESIDIO=1`, `DLP_DATA=/data`). Run with `cloud-dlp/compose.yaml`:
  ```bash
  cd cloud-dlp
  DLP_PASSWORD="your-strong-password" docker compose up -d --build
  ```
- **Single-EC2 + Docker Compose + Cron:** See [cloud-dlp/AWS-HOSTING.md](cloud-dlp/AWS-HOSTING.md) for SSH-tunneled private dashboard setup, hourly cron scanning against the shared Docker volume, and gradual S3 connection.
- **S3 Quarantine Invariants & OIDC Proxy:** Before enabling `DLP_QUARANTINE_BUCKET`, `backend/cloud.py` preflights both source and quarantine buckets to enforce:
  1. Distinct source and quarantine buckets.
  2. Bucket versioning disabled (`Status` unset).
  3. All four S3 Public Access Block flags enabled.
  4. `BucketOwnerEnforced` object ownership.
  5. `DLP_CONTROLLED_WRITERS=1`.
  See [cloud-dlp/deploy/README.md](cloud-dlp/deploy/README.md) for IAM scoping, OIDC reverse proxy setup, and acceptance checklist.
- **EventBridge Scheduler (ECS Fargate):** [cloud-dlp/deploy/scheduler.yaml](cloud-dlp/deploy/scheduler.yaml) provides a CloudFormation template (initially `DISABLED`) with an SQS dead-letter queue for scheduled ECS runs. Note that ephemeral Fargate tasks do not share local SQLite state with an EC2 volume.
- **GitHub Actions:** [cloud-dlp/.github/workflows/demo.yml](cloud-dlp/.github/workflows/demo.yml) runs `make verify`, seeds synthetic files, and runs consecutive scans on manual trigger or daily schedule.

---

## Testing & Benchmarks

Run the full verification pipeline from `cloud-dlp/`:

```bash
cd cloud-dlp
make verify
```

`make verify` runs:
1. `cd frontend && npm run build` — Builds the Vite bundle into `frontend/dist/`.
2. `cd frontend && npm test` — Executes `4` Node tests in `frontend/test/policy.test.js` covering built-in validation, Luhn/Verhoeff checksums, custom rule serialization, and pattern guards.
3. `python3 -m scripts.verify` — Executes `11` Python `unittest` tests across:
   - `tests/test_formats.py`: DOCX tables, PDF pages, nested JSON, quoted multiline CSV.
   - `tests/test_integration.py`: Policy publish/conflict (`409`), CSV/TXT scan, enforcement caching, malformed JSON handling, failed quarantine recovery, dry-run cache isolation, policy rollback, and audit tampering detection.
   - `tests/test_release.py`: Mocked S3 readback/tag verification before conditional delete, snapshot restoration, and RS256 OIDC role enforcement (skipped if `PyJWT`/`cryptography` from `requirements-aws.txt` are not installed).
4. `python3 -m backend.benchmark` — Runs `140` deterministic synthetic fixtures (`14` cases × `5` formats × `2` contexts) against the built-in rules.

> **Verification scope:** The automated suite uses synthetic fixtures, local temp storage, and mocked S3/JWKS responses. Live S3 buckets, EventBridge Scheduler execution, real OIDC provider integration, and Presidio accuracy/latency require acceptance testing in the target AWS environment.

---

## Backup, Recovery & Audit Verification

1. Stop scheduled scans and active API writes so no `operator.lock` or SQLite transaction is in progress.
2. Back up the entire `DLP_DATA` directory (`state.sqlite3`, `source/`, `quarantine/`, `released/`).
3. Restore into a fresh directory and verify integrity against a separately recorded chain head:
   ```bash
   python3 -m backend.app verify-audit --expected-head <SAVED_SHA256_HEAD>
   ```
4. Comparing against an externally retained head (or S3 checkpoint) detects chain truncation or full rewrites that internal chain verification alone cannot detect.
