# Implementation Plan: Stratosphere Dataset Pilot

**Branch**: `004-stratosphere-dataset-pilot` | **Date**: 2026-09-29 | **Spec**: [spec.md](./spec.md)

## Summary

Add a deliberately narrow offline dataset runner and a rendered Kubernetes Job
for one declared pcap. A native audit sidecar gates the init sequence through a
shared ephemeral marker, while an input container fetches a sealed private
MinIO object and digest-pinned Zeek and Suricata init containers analyze it. A
second native sidecar archives that immutable local pcap to R2 concurrently
with analyzer execution. The unprivileged main
container reuses Trawl's normalizers, writes replay-marked Parquet, performs a
separate CTU flow-label join, compares a second same-image `zeek -r` output,
publishes with separate write-only credentials, writes the manifest last, and
waits for the audit outcome before the Job can report complete.

This is pilot plumbing, not the roadmap's general `AnalysisJob`: there is no
new CRD, controller, recurring scheduler, packet ring, or live-observation
delivery.

## Technical Context

**Language/Version**: Go 1.26.7

**Primary Dependencies**: existing observation, storage, audit, config and
sanitize packages; `parquet-go` for typed Parquet output; Kubernetes batch/v1
types for deterministic Job rendering

**Storage**: one private transient MinIO staging bucket, one private R2 pcap
archive, one private R2 derived-output bucket, separately mounted credentials,
and an `emptyDir` analysis work volume

**Testing**: plain Go unit tests; rendered-manifest contract tests; storage
boundary tests against fakes; opt-in cluster/R2 pilot that fails rather than
skips once selected

## Constitution Check

| Principle | Design evidence | Assessment |
|---|---|---|
| I. Passive and Fail-Open | Offline analyzers read a file in an isolated pod with no host network, interface, capability, or packet transmit path. | Pass |
| II. Declarative Control and Truthful State | One Kubernetes Job declares one run. Kubernetes owns execution status; the R2 manifest, written last, is the only completed-dataset claim. No general CRD is introduced for a one-capture experiment. | Pass for pilot; a reusable AnalysisJob remains WS2 work. |
| III. Evidence Integrity and Least Privilege | A sealed SHA identity precedes analysis; images are digest-pinned; staging-read, archive-write, derived-write and audit identities are separate; private MinIO is transient under ADR-0020. | Pass; security review required for Job and bucket policies. |
| IV. Observable and Correlatable | Original event time and Community ID are retained; the manifest exposes per-log counts and the join report exposes match provenance and unknowns. | Pass |
| V. Verification at Every Boundary | Pure label/manifest tests, job security contract tests, fake-store publication tests, an explicit no-trigger test, and one opt-in real R2/analyzer pilot are named. | Pass when executed evidence exists; the opt-in pilot is not a gate before then. |
| VI. Small, Phased and Reversible | One Job and one capture; deletion removes compute and `emptyDir` data, while MinIO staging and private R2 outputs remain explicit objects with exact-key cleanup. Bulk scheduling and the general CRD are deferred. | Pass |

### Compatibility and time model — approved

The existing envelope already stores analyzer `event_time` separately from
Trawl `observed_at`, despite the stale roadmap wording. Inspection and a
boundary test then found a separate incompatibility: v1alpha1 requires `tap`
for Zeek/Suricata and requires `target.node` universally. An external R2 pcap
has no truthful value for either field. A Parquet-only `delivery_mode` column
does not solve that provenance failure because the embedded envelope would
still be invalid.

No synthetic tap or node is introduced. The approved v1alpha2 origin union is
in [compatibility-proposal.md](./compatibility-proposal.md) and ADR-0019. Live
producers remain on v1alpha1 while the pilot writes v1alpha2 to Parquet only.

### Audit lifecycle

ADR-0018 recommends treating intentional malware-dataset processing as a
security-sensitive evidence transformation. The Job receives an audit client
certificate, never ledger credentials. Its sidecar commits an allowed intent
before exposing an authorization marker. The main container exposes a bounded
outcome document only after publication and waits until the sidecar durably
commits it. Pod loss can leave an intent with no outcome; reconciliation is out
of scope for the pilot, and no status claims otherwise.

### Upgrade, rollback and cleanup

The pilot adds no API version or installation-config field. Rollback deletes
the pilot Job, ServiceAccount, Role/RoleBinding if any are rendered (none are
expected), and its three data Secrets, then removes derived objects by the exact
manifest keys if desired. The sealed MinIO source is read-only to analysis and
is evicted only after both durable branches verify. Audit entries remain
under retention. No cleanup operation uses a prefix broader than the declared
capture ID.

## Source Layout

```text
cmd/dataset-pilot/                 # fetch, audit-sidecar, and process commands
internal/dataset/                  # manifest, normalization, Parquet and label join
internal/datasetjob/               # deterministic batch/v1 Job rendering
config/samples/dataset-pilot/      # private-bucket Secret shape and one Job input
test/contract/                     # rendered privilege/credential isolation
test/e2e/                          # opt-in single-capture pilot and saved report
docs/src/content/docs/adr/0018-*   # ledger decision
```

## Verification Strategy

1. Make the timestamp, label semantics, publication ordering and manifest
   tests fail against absent implementation, then implement the pure package.
2. Make a rendered Job test fail unless it has no API token, host access,
   capabilities, Loki/event-worker path, public URL or audit bucket credential.
3. Run package tests and `make lint-fix`, `make test`, `make verify`, and
   `make security`; report only commands actually executed.
4. Build and push digest-pinned images, create role-scoped credentials, stage
   exactly one selected CTU-13 scenario in MinIO, and run it. Save the manifest, match report,
   sample rows and Zeek diff evidence under `test/e2e/results/`.
5. Stop. Do not enumerate or schedule additional captures without explicit
   approval.
