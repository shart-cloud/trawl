# Tasks: Stratosphere Dataset Pilot

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), and ADR-0018

**Tests**: Every behavior task begins with the named failing test. A selected
real-pilot test fails on missing prerequisites; it does not silently skip.

## Phase 1: Decision and pure dataset contract

- [x] T001 Record the ledger-versus-research decision and rollback implications in ADR-0018
- [x] T001A Resolve the v1alpha1 tap/node incompatibility through ADR-0001 using `compatibility-proposal.md`; Option A was approved before implementation resumed
- [x] T002 Add failing tests for replay-marked Parquet rows that preserve 2011-2020 event times without changing the envelope
- [x] T003 Add failing tests for manifest identity, per-log counts, stable output keys, and write-manifest-last publication
- [x] T004 Add failing CTU label tests for Community ID precedence, reverse-direction 5-tuple/time fallback, background-as-unknown, and unmatched-as-unknown
- [x] T005 Implement `internal/dataset` and make T002-T004 pass

## Phase 2: Isolated offline Job

- [x] T006 Add a failing rendered-Job test proving no API token, host namespace, capability, Loki destination, live observation output, analyzer audit credential, or shared input/output Secret
- [x] T007 Implement `internal/datasetjob` with audit sidecar, private MinIO fetch, digest-pinned analyzer init containers, comparison Zeek run, unprivileged publisher, bounded resources, and `emptyDir`
- [x] T008 Implement `cmd/dataset-pilot` fetch, audit-sidecar, process/compare/join, and publish commands without logging packet data or credentials
- [x] T009 Add audit action enum and tests for one allowed intent plus succeeded/failed outcome, using only the existing mTLS sink
- [x] T010 Add sample Secret shapes and a one-capture Job input without credentials, public capture URLs, floating image tags, or audit-bucket references
- [x] T010A Record the approved private-MinIO staging exception in ADR-0020 and add an isolated archive sidecar that verifies R2 archival concurrently with analyzer execution

## Phase 3: Automated boundaries

- [x] T011 Add a no-trigger test with armed-policy fixtures proving zero CaptureJobs and unchanged dedup, cooldown, and rate-limit state
- [ ] T012 Add a storage-boundary test proving reader credentials cannot publish, writer credentials never read the pcap, and the manifest is the final object (mount isolation and manifest-last pass; external bucket policy proof remains)
- [x] T013 Add old-timestamp isolation coverage proving dataset records do not enter Loki cursor or live policy paths
- [ ] T014 Run focused tests, `make lint-fix`, `make test`, `make verify`, `make security`, and `git diff --check`; record only executed results (`make test` passed before the final datasetjob-only fixes; current focused tests, `make verify`, `make security`, focused lint, and diff check pass; repository-wide lint remains red on three pre-existing audit/Hubble findings)

## Phase 4: One real pilot, then stop

- [ ] T015 Select one mixed CTU-13 scenario and record exact sealed MinIO keys, archival R2 keys, and SHA-256 values without exposing credentials or public URLs
- [ ] T015A Stage that capture and its labels in private MinIO under a sealed SHA-256 identity; do not claim automatic eviction until it is implemented and observed
- [ ] T016 Build and push immutable dataset-runner, Zeek and Suricata images and render the Job with exact digests and analyzer-content digest
- [ ] T017 Execute exactly one Job and retain its Kubernetes termination/status evidence and private R2 object listing
- [ ] T018 Verify manifest fields, record counts by log type, original event-time range, label match report, sample joined rows, and same-version Zeek record diff
- [ ] T019 Save the redacted pilot report under `test/e2e/results/`, mark only observed outcomes complete, and stop before any bulk run
