# Deployment handoff

## Private demo on existing hardware

Use Python 3.12 and run `sh scripts/start.sh` from the project directory. The release includes the compiled React app. The script uses exact installed core dependencies when available, otherwise creates a virtual environment and installs them. It runs backend tests and the corpus benchmark, then starts the dashboard on 127.0.0.1:8000. Use `sh scripts/start.sh --check` to verify without starting a listener. The dashboard supports uploads immediately. A clean environment needs access to the Python package index. To rebuild the frontend use Node 22.13+, npm ci in frontend/, then make verify. To include Presidio in a single container set DLP_PASSWORD and run docker compose up --build. The volume retains the database and quarantine files. Schedule the scan command on the same host against the same data directory. Use one active scanner and a filesystem supporting SQLite transactions and POSIX locks.

## Cloud profile

Use separate dedicated, unversioned source and quarantine buckets with BucketOwnerEnforced ownership, all four public-access blocks, private bucket policies and restricted reviewer access. Provision role permissions for list, conditional reads and deletes on the source, and read, create, tag, and verified review operations on the quarantine and private release prefixes. Both identities require GetBucketVersioning, GetBucketOwnershipControls and GetBucketPublicAccessBlock. Grant object-tag reads for destination verification. Protect the quarantine bucket from writes outside the trusted application. Use a dedicated reader role for report-only scans. Keep checkpoint storage separate and grant the scanner create-only access.

- DLP_S3_BUCKET and DLP_S3_PREFIX select the discovery scope. Without DLP_QUARANTINE_BUCKET the scanner reports findings.
- DLP_QUARANTINE_BUCKET enables containment. DLP_CONTROLLED_WRITERS=1 asserts that ingestion and remediation serialize changes to the same key. Set it only when the deployment enforces this invariant. Both source and quarantine are preflighted before cloud mutations. Source removal requires a verified readback and a matching ETag.
- DLP_CHECKPOINT_BUCKET enables append-only external audit checkpoints after runs. Retain checkpoints independently and compare against the matching database snapshot with verify-audit --expected-head.
- The scheduler.yaml template accepts an existing ECS cluster, task definition, task and execution roles, subnets, and security groups. The scan task must have the image, IAM credentials, connectivity and persistent state configured. The schedule starts disabled. The queue captures invocation failures. Monitor task exit codes separately.
- For a continuously running single-instance dashboard with local SQLite, schedule its CLI on the same machine. Isolated tasks using independent ephemeral volumes cannot share dashboard state.

## Identity

Install requirements-aws.txt. Put an OIDC-aware proxy in front of the dashboard, terminate TLS and configure the proxy to forward a signed RS256 bearer token on all asset and API requests. Set DLP_OIDC_ISSUER, DLP_JWKS_URL, DLP_AUDIENCE and optionally DLP_ROLE_CLAIM (default roles). The claim must be an array of strings. The scanner validates signature, expiration, issuer and audience. Use operator for uploads/scans, policy_admin for publishing/rollback, reviewer for release/delete, and auditor for read access. The authenticated subject is recorded for policy and review changes. Use separate scoped cloud credentials for each deployment identity.

## Acceptance before real remediation

Run the synthetic profile and disposable cloud bucket tests before granting source DeleteObject. Check restricted reviewer reads, conditional-delete conflicts, stale policy writes, Presidio recognition, the private HTTPS callback and token audience. Take a consistent snapshot with writers stopped and restore it to a separate directory. Verify its trusted external head and one quarantined object's SHA-256. Use python -m backend.workload for the 1 GiB mixed-format extractor benchmark on the target host. Measure multiple scheduled runs to select an interval with headroom. No resources are provisioned by the local verification commands.

## Release verification

The clean-directory build passed 4 frontend tests and 11 backend tests. The backend suite covers simulated S3 operations, locally signed role tokens, quarantine failure recovery and snapshot restoration. The structured detector matched all 140 synthetic fixtures across the five supported formats. Those fixtures derive from 14 text cases and are regression coverage. The 1 GiB mixed-format extractor and detector run processed 53,358 objects in 93.3 seconds at 11.0 MiB/s with 237 MiB peak RSS on the development Mac. This measurement excludes network, storage writes and Presidio.

Live S3, the scheduler stack, an identity-provider callback, Docker startup and the Presidio model profile still require acceptance testing in the deployment environment. The synthetic suite does not provide an independent held-out evaluation or target-host p95 scheduling latency.
