# Cloud Storage DLP

React and Vite dashboard backed by a Python Flask API and SQLite. The browser publishes rules to the same policy store the scanner reads. Each scan records its policy revision. The local profile supports verified quarantine, release, deletion and hash-linked audit events.

## Run the integrated demo

Use Node.js 22.13+ and Python 3.12 on macOS or Linux.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
npm ci --prefix frontend
make verify
make demo
```

Open [the dashboard](http://127.0.0.1:8000). Select **Run scan** to inspect the two seeded files. Try adding `EMP-[0-9]{6}`, testing with synthetic text, publishing the policy, and uploading a TXT file containing the synthetic code. Use **Findings and quarantine** to view the action history or record a decision. Release writes a verified private copy under `data/released` and retains the quarantine copy. Delete removes the quarantine copy. The database and private files live under `data/` by default.

The local profile uses one operator and one application-owned source folder. Upload through the dashboard so writers participate in the same file lock. Run the web process on loopback. For an existing machine and private HTTPS reverse proxy, set `DLP_PASSWORD`, use username `operator`, and restrict network access to team members. Before taking a backup, stop scans and copy the complete data directory. Restore it into a new directory first.

## Scheduled scans and S3

Point both the scheduler and the web process at the same absolute `DLP_DATA` path. Run `python -m backend.app scan` from cron or launchd using the same environment, account and project working directory. The included GitHub Actions workflow runs synthetic verifications and scheduled scans. Each runner starts with disposable storage. The live dashboard requires the Python API and persistent disk. Serve it on an existing team machine for the no-subscription profile.

For startup, Docker Compose, opt-in S3 containment, OIDC, external checkpoints and the EventBridge scheduler template, see [deployment instructions](deploy/README.md). Run `sh scripts/start.sh` for one-command local setup from the release archive.

## Interview demo

1. Start the seeded dashboard with `make demo`. Use **Dry run** to count matches, then **Run scan** to contain the matching local file. The dry run reads the published policy and writes run statistics. It leaves the source, quarantine, findings and enforcement cache untouched.
2. Add a synthetic employee ID rule and publish it. Restore an earlier rule set from **Policy history**. Restores append a new revision, and conflicting edits are rejected when their expected revision is stale.
3. Review a finding and use **Verify audit chain** to inspect the verified event count and SHA-256 head. To compare against a head you saved separately, run `python3 -m backend.app verify-audit --expected-head SAVED_SHA256`. Comparing to a saved head checks whether the current chain matches that snapshot. Internal chain verification alone cannot detect a fully rewritten chain or a removed suffix.

Run `make benchmark` for file-level precision and recall on a deterministic synthetic corpus of 140 documents across five formats, derived from 14 labelled text cases in two contexts. The metrics describe only these regression fixtures. The integration suite separately exercises extraction, quarantine and review.

Suggested résumé bullets

- Built a Python/Flask and React DLP scanner that detects rule-based sensitive data across TXT, CSV, JSON, PDF and DOCX, with checksum validation, dry-run scanning, and verified local quarantine.
- Implemented append-only policy revisions with conflict-safe rollback and SHA-256 audit verification. Added automated coverage for malformed inputs, stale policy writes, and recovery after a failed quarantine.
