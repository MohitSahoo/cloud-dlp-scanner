# Cloud Storage DLP Scanner
## Product requirements and single-pass build contract

**Outcome.** A scheduled Python service inspects new or changed S3 objects, explains each validated finding, preserves flagged files in restricted quarantine, and records what happened. An operator can add or remove regex checks through a website. A reviewer controls the final disposition of each file.

**Delivery boundary.** Two engineering phases produce the scanner and its administrative workflow. Phase 3 is a deployment plan. The companion React + Vite dashboard runs locally as a local policy editor. The scanner, shared policy publication, quarantine workflow and release gates below are implementation requirements. All thresholds are proposed acceptance targets, not measured results.

| Milestone | Working outcome | Evidence required to exit |
|---|---|---|
| 1 · Discover and detect | Reproducible, read-only scan of all five file types | Labelled corpus, per-rule reports, error manifest, second-run deduplication |
| 2 · Contain and operate | Scheduled scanner, recoverable quarantine, human review, versioned policies and dashboard | One command passes detector, storage, API, UI, failure-recovery and privacy tests |
| 3 · Host for free | Shareable synthetic demo and an option for persistent, private use | HTTPS page, traceable policy revision, successful scheduled run and restore rehearsal |

### Scope and users

The source is the attached *Cloud Storage DLP Scanner*, especially slides 5–6 and 10–16. Preserve its Python/boto3, regex/checksum, Presidio/spaCy, Docker, pytest and EventBridge architecture for AWS. The dashboard brings the deck's proposed findings view into phase 2 and adds the requested rule management. Containment preserves the original bytes. Content rewriting, OCR, live credential validation, additional countries' IDs and upload-event triggers are outside this release.

| Actor | Allowed actions |
|---|---|
| Operator | Configure bucket scope and schedule, inspect run health, retry failed jobs |
| Policy administrator | Draft, preview, publish and retire regex rules, roll back a policy |
| Reviewer | View assigned findings, release to an approved private destination or explicitly delete a verified quarantine copy |
| Auditor | Read masked finding and action history, verify hashes and run metrics |
| Scanner identity | Read in-scope source objects, write/read back quarantine, tag and log, conditionally remove verified source; no human disposition rights |

## Phase 1 · Read-only discovery, extraction and detection

**Entry point.** Deliver a locked Python environment, pinned English spaCy model, a Docker image and a CLI. A fresh checkout must run the synthetic profile without AWS credentials. Expose equivalent commands to initialize fixtures, validate policy, scan once in report-only mode, and print evaluation results. Fail startup with a specific configuration error when a required model, bucket scope or policy is missing.

**Discovery.** Page through every key under the configured source prefix. Exclude quarantine, staging, released files, logs and internal state. Persist bucket, key, ETag, optional version ID, policy revision and processing status. An ETag identifies changes during discovery. Compute SHA-256 over original bytes for integrity. Acquire a lease per object and revision, and resume expired leases. Exclude previously successful work only when both object identity and detector configuration match. New policy revisions must trigger reevaluation even for unchanged files. A parser error or checkpoint crash leaves a retryable or explicitly skipped item.

**Extraction contract.** Proposed demo limit is 10 MiB per object, 40 MiB decompressed, 30 seconds per extraction. Stream downloads with a hard byte cap. Bound parser memory and isolate document workers. Store offsets against extracted Unicode text and a logical location such as page or row. Parse data as inert content.

| Format | Required extraction | Boundary fixture |
|---|---|---|
| TXT | Decode UTF-8 with optional BOM and retain line positions | Invalid encoding produces an explicit error |
| CSV | Parse quoted fields and multiline rows, retain row/column positions | A quoted comma stays in one field |
| JSON | Traverse string and numeric values, record JSON path | Malformed input stays uninspected |
| PDF | Extract text per page, annotate empty or image-only pages | Mixed text/image PDF reports partial coverage |
| DOCX | Read paragraphs and table cells in document order | Reject damaged archives and decompression beyond budget |

Scan complete logical text units within the memory budget. If chunking is added, preserve matches across chunk boundaries, deduplicate by entity and offsets, and prove parity with the unchunked reference. Files with partial extraction can yield findings, but can never count as fully inspected or clean.

**Detector contract.** Run Python regex with explicit ASCII semantics for policy patterns. Permit only the documented portable subset for custom rules. Apply each built-in validator after the regex match and keep its stable identifier in the finding. Pin recognizer configuration, language, region and model in the run manifest. Changes to any of these inputs invalidate the previous scan cache.

| Detector | Candidate and confirmation | Required counterexample |
|---|---|---|
| Payment card | 13–19 digits, optional single spaces/dashes, normalize then Luhn | Same candidate with a changed check digit |
| Aadhaar | 12 digits starting 2–9, compact or grouped 4-4-4, normalize then Verhoeff | Correct length with invalid checksum |
| PAN | Five uppercase letters, four digits and a final uppercase letter; fourth character in `ABCFGHLJPT` | Correct outer shape with an unsupported entity code |
| AWS access key ID | AKIA followed by exactly 16 uppercase alphanumerics | Wrong length, lowercase suffix or longer contiguous token |
| GitHub classic token | ghp_ followed by exactly 36 alphanumerics | Wrong prefix or a partial match inside a larger identifier |
| Person, email, phone | Microsoft Presidio with pinned English spaCy model and configured phone regions including India; start score threshold at 0.60, calibrate on development split | Ambiguous single word, random digit sequence and realistic clean prose |
| Custom regex | Named ASCII rule with durable ID and format validation | Empty pattern, syntax error, unsupported feature or evaluation timeout |

Use synthetic values only. Counting a format match identifies an exposure candidate and does not establish that a token is live or an ID belongs to a person. Keep one finding per distinct entity/rule/location and one containment decision per object. Persist counts, location, validator and confidence where applicable. Raw values and surrounding text stay out of audit records, stack traces and UI responses.

**Phase 1 exit.** Freeze a labelled manifest of at least 100 synthetic objects across all five formats, including clean files, mixed entities, look-alikes, empty files and malformed inputs. Separate calibration and held-out fixtures. Compare expected object labels and entity spans. Report file-level precision TP/(TP+FP), recall TP/(TP+FN), false-positive rate FP/(FP+TN), coverage and per-entity counts. Report undefined denominators as N/A. Proposed targets on the held-out corpus are precision and recall ≥95% and false-positive rate ≤5%. Report parser skips separately with reasons. Record wall time, peak memory, object count and bytes for a reproducible 1 GiB mixed workload; size the production interval above measured p95 runtime with 25% headroom. Exit requires zero source mutations, passing golden checksum cases, and no duplicate records on replay.

## Phase 2 · Containment, human review and rule management

**Safe initial configuration.** Use separate private source and quarantine buckets. Limit automated removal in v1 to dedicated unversioned sources whose access policy the operator controls. Preflight rejects enabled or suspended versioning for automatic removal, ambiguous bucket policies, unsupported conditional deletes or missing reviewer isolation. In those cases report findings and record containment as blocked. Versioned objects require a separately designed historical-version policy. Block public access at the bucket boundary and restrict read permissions before placing the first byte in quarantine.

| Durable state | Operation | Recovery or failure behavior |
|---|---|---|
| Detected | Commit finding and remediation intent; allocate deterministic opaque quarantine key | Resume the recorded intent on replay |
| Copied | Write the exact inspected bytes to private quarantine using create-only semantics | If destination exists, verify its bytes and ownership before reuse |
| Verified | Independently read the destination; compare SHA-256 and length; verify reviewer access restrictions; tag finding ID, primary rule and UTC timestamp | Any mismatch leaves the source intact and the case open |
| Source removal pending | Commit intent, then conditionally delete the source using its inspected ETag | Precondition failure queues a fresh scan. Permission or transport failure records an unresolved action |
| Quarantined | Reconcile the removal response, verified destination and source state; append final action | An ambiguous response stays pending until reconciled; a newly uploaded source is scanned independently |
| Released or deleted | Reviewer supplies reason and expected case revision; release creates and verifies a private copy at a new key; deletion needs explicit confirmation | Concurrent/stale requests receive conflict. A failed release keeps the quarantine copy available |

For v1, hold an application-level per-key writer lease respected by all ingestion and remediation writers through final removal. Conditional ETag deletion alone cannot distinguish a same-content rewrite with the same ETag. If external writers bypass that lease, keep automated removal disabled for that source. Source deletion requires prior durable intent, verified bytes, restrictive permissions and successful tags. Give the release identity access only to the approved private release prefix. Exclude that prefix from rediscovery. Quarantine retention after a verified release is a separate recorded reviewer action.

**Audit and state.** Use SQLite with transactions and a persistent volume for the single-instance profile. Allocate tables for objects, scan runs, findings, remediation intents, reviews, immutable policy revisions and append-only events. Unique constraints cover object identity plus configuration revision, finding fingerprint and idempotency key. Each event records UTC time, actor, request ID, run ID, bucket, protected object key, ETag, SHA-256, rule ID/version, action, outcome and reason code. Restrict raw key visibility because filenames may contain PII. Show opaque IDs to general viewers. Hash canonical event bytes together with the previous event hash in commit order. Periodically checkpoint the chain head to independently protected storage; chain verification alone cannot prove that a privileged writer retained the newest events.

**Scheduling.** EventBridge Scheduler launches the Python container on an approved AWS runtime, with execution and task roles separated. Configure source and quarantine explicitly, bounded retries with backoff, a dead-letter destination, and one active scan lease per scope. Expose last success, last attempt, backlog, failures and partial coverage. A queued retry uses the original policy snapshot. A later scheduled run may select a newer one.

### Dashboard and policy contract

The companion website ships with the five structured checks. Add a name and pattern, test synthetic input, remove a check after confirmation, then export JSON. Draft changes persist in that browser. Presidio entities remain a separate scanner configuration. The implementation team must retain this portable mode and add the shared publication workflow below.

| View | Operator action | Server guarantee |
|---|---|---|
| Rules | Add or retire a named check, inspect pattern and validator, preview counts, compare revisions | Admin-only mutation; compile and run bounded positive/negative examples in the scanner engine before publication |
| Runs | Select run; inspect files listed, inspected, skipped, flagged and failed | Counters reconcile to per-object terminal states and expose incomplete work |
| Findings | Filter by rule, run, status or time; inspect hash, reason and action timeline | No raw matches; pagination and role-filtered access |
| Review | Release to configured private destination or confirm deletion with a reason | Recheck role, expected revision and current case state in the transaction |

**Policy interchange.** Export UTF-8 JSON with schema_version=1 and rules as an ordered array of objects with id, name, pattern and validator. Retain built-in IDs and exact canonical definitions while included. A custom ID is custom- followed by a UUID and uses the format validator. Support at most 100 rules, 60 characters per name, 256 printable ASCII characters per pattern and 4,096 characters per preview. Enforce unique IDs, case-folded names and patterns. Reject zero-width rules, unsupported syntax, unknown validators and an empty published policy. Retiring a rule removes it from future snapshots and preserves historical findings. Browser preview is advisory; the Python worker is authoritative. Run untrusted matching in a terminable process and treat timeout as a scan error. Never conclude clean after a timeout.

**Shared API.** Proposed endpoints are GET /api/policies/current, POST /api/policies/preview, POST /api/policies (requires If-Match of the current revision), GET /api/runs, GET /api/findings, GET /api/findings/{id}/events and POST /api/findings/{id}/decisions. The last endpoint accepts action, reason, case revision and an idempotency key. Use 201 for committed changes, 400/422 for invalid input, 401/403 for identity or permission failures and 409/412 for conflicts. Authenticate private routes using an established OIDC session, protect cookie-authenticated writes against CSRF, and authorize every request on the server. Return only masked metadata. Handle an expired session without applying a pending mutation.

A publish transaction inserts an immutable policy, validates its digest and atomically advances the current pointer. Every run pins its revision at start. Rollback republishes a prior revision as a new revision. A dashboard draft or export alone does not activate a shared policy.

### One-command release gate

Deliver a make verify target that builds from a clean checkout, boots a temporary S3-compatible test service, installs the pinned model, seeds deterministic fixtures, runs the following checks and exits nonzero on any failure. Run the second scan and fault retries within that same invocation. Retain only sanitized reports. Ship an environment template, locked dependencies, bucket/IAM templates, migrations, backup/restore instructions and a single startup command. These are build acceptance criteria.

| Case | Action | Required evidence |
|---|---|---|
| Happy path | Scheduled scan sees a structured-ID fixture and clean control | Correct finding and reason, matching source/destination SHA-256, restricted read, only the flagged source removed, 100% complete audit fields |
| Edge | Paginate a listing; scan a multiline CSV, a DOCX table and a file with several matching entities twice | Every supported object considered; one action per object; stable counters and no duplicate finding |
| Fault | Interrupt after copy, corrupt destination separately, deny source removal and simulate log outage | No deletion before verified copy and durable intent; retries converge or show explicit unresolved state |
| Race | Replace the source during scanning and submit overlapping review or policy revisions | Replacement survives; stale actions conflict; immutable run policy can be reproduced |
| Policy lifecycle | Add EMP-[0-9]{6}, preview positive/negative examples, publish, rescan old fixture, retire rule and rerun | Scanner adds then removes coverage under new revisions; historical finding retains original explanation |
| Privacy and access | Viewer attempts publish/delete; search logs and exported reports for fixture canaries | Forbidden operations fail and no raw values appear |
| Human review | Release one file, confirm deletion of another, repeat each request | Private restored bytes verify, exactly one disposition per request, reviewer and reason recorded |
| Recovery | Restore database and object volumes into an isolated instance and replay pending work | Audit chain verifies to checkpoint and no verified file is lost |

Use emulator tests for deterministic failures. Before enabling real AWS removal, repeat conditional-delete, access denial, public-access-block and recovery checks in dedicated disposable AWS buckets with synthetic objects. Leave the real deployment in report-only mode until that evidence exists.

## Phase 3 · Free hosting plan

**Recommended for the college demonstration.** Host the compiled React dashboard on GitHub Pages and run the completed scanner against synthetic S3-compatible storage inside a standard GitHub Actions runner. This gives the team a public website and a scheduled, reproducible backend demonstration with no AWS account or paid model API. A fresh runner resets the demo buckets, review queue and database after each job. For a continuing case queue, use the private profile below.

1. Create a public repository containing the React dashboard source, synthetic fixtures and reviewed demo policy. In react-dashboard/ run `npm ci`, `npm test` and `npm run build`. Copy the full contents of dist/ into docs/ on the publishing branch, preserving assets/ and the worker bundle. Select Settings → Pages → Deploy from a branch → main → /docs. Open the generated HTTPS URL and add, reload, test, remove and export a synthetic rule.
2. To change the scheduled demo policy, export policy.json, review the diff and commit it to config/demo-policy.json. The write permission boundary is repository review. Public visitors' browser drafts affect only their own browser. The runner reads the committed revision and records its digest.
3. After phases 1 and 2 pass, add a workflow with workflow_dispatch and cron “17 3 * * *” (03:17 UTC, 08:47 IST). Use a standard public-repository Linux runner, read-only repository permissions, one concurrent demo job and a 30-minute timeout. Pin dependencies/actions. Start a private job-local S3 emulator, seed fixtures, run make verify and perform a second incremental scan within the same job.
4. Print only aggregate counts, policy digest and pass/fail status to the run summary. Keep demo buckets and SQLite job-local. Disable paid larger runners, paid external APIs, AWS credentials, public findings endpoints and persistent artifact uploads. GitHub Pages serves static files; it cannot run the Python worker. Scheduled jobs may be delayed and inactive public repositories can have schedules disabled after 60 days.
5. Verify the published UI at phone and desktop widths, use manual dispatch first, then confirm a scheduled run used the intended commit. Revert the policy commit to roll back. Disable the workflow and Pages to take down the demo.

**Persistent private profile.** Use an existing team machine with Docker, persistent volumes for S3-compatible storage and SQLite, and an OS timer invoking the same scanner CLI. Run the phase 2 API and dashboard on the same origin. Bind to loopback and expose only the authenticated application through private HTTPS using Tailscale Serve with an eligible Personal plan. Enroll team devices, restrict access to the team, and keep object storage private. Back up both data volumes consistently, restore to a separate directory and verify one audit chain and one quarantined hash. The machine must stay awake for scheduled scans. This avoids a new hosting subscription and depends on existing hardware, power, connectivity and available disk. Real AWS S3, container compute and EventBridge usage have separate billing and are outside the zero-cloud-bill profile.

**Sources checked for deployment and S3 behavior**

- [GitHub Pages availability and setup](https://docs.github.com/en/pages/getting-started-with-github-pages)
- [GitHub Actions billing for standard public runners](https://docs.github.com/en/actions/concepts/billing-and-usage)
- [Scheduled workflow behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
- [Private HTTPS with Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) and [Personal plan eligibility](https://tailscale.com/docs/account/manage-plans/free-plans-discounts)
- [S3 conditional delete behavior](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html) and [versioned deletes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjects.html)
