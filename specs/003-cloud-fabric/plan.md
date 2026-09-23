# Implementation Plan: AWS Cloud Fabric

**Branch**: `003-cloud-fabric` | **Date**: 2026-09-20 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/003-cloud-fabric/spec.md`

## Summary

Extend the existing `PortMirror` lifecycle with an AWS VPC Traffic Mirroring
variant for exact ENI sources and a pre-existing Traffic Mirror target. The
manager uses workload identity and reconciles one UID-tagged AWS mutation per
cycle through a read-plan-audit-apply-read state machine. Status becomes active
only after EC2 read-back confirms the complete filter, rule, and session graph;
deletion holds the existing finalizer until every UID-tagged resource is
verified absent.

GCP and Azure are intentionally absent from the implementation. Their currently
documented mirroring paths do not meet the constitution's passive-traffic gate.

## Technical Context

**Language/Version**: Go 1.26.7

**Primary Dependencies**: controller-runtime 0.24.1, Kubernetes API 0.36.0,
AWS SDK for Go v2 (`config`, `service/ec2`, `service/sts`, and later
`service/cloudwatch`), existing audit and status packages

**Storage**: Kubernetes API for desired/observed state; existing MinIO-compatible
write-once audit ledger; AWS EC2 APIs for provider state; CloudWatch for
attributable operational measurements

**Testing**: Plain `go test`; deterministic provider and admission unit tests;
envtest reconciliation tests; generated CRD/RBAC contract tests; opt-in AWS e2e
acceptance with real packet receipt and cleanup evidence

**Target Platform**: Talos Linux on Kubernetes; AWS access supplied to the
controller-manager through platform-issued pod workload identity

**Project Type**: Kubebuilder v4 single-group Kubernetes operator

**Performance Goals**: Detect provider drift within the existing five-minute
resync plus API latency; issue at most one AWS write per reconciliation; make an
already matching mirror generate zero writes across repeated resyncs

**Constraints**: Passive and fail-open for workload traffic; audit fail-closed
for every provider mutation; no static AWS keys; exact-resource selection only;
low-cardinality metrics; nil means unmeasured; finalizer retained while cleanup
is failed or unverifiable

**Scale/Scope**: Homelab-scale installation; one account and region per
`PortMirror`; 1-48 exact ENIs; one pre-existing target; one owned filter, 2-4
owned rules, and one owned session per ENI

## Constitution Check

*GATE: passed before Phase 0 research and re-checked after Phase 1 design.*

| Principle | Design evidence | Assessment |
|---|---|---|
| **I. Passive and Fail-Open** | AWS Traffic Mirroring copies ENI traffic to an existing target. Trawl changes no interface, route, security group, workload, or forwarding policy. Provider/audit/controller failure leaves production traffic untouched and does not tear down a working mirror as recovery. GCP and Azure are deferred because they fail this gate. | **Pass** |
| **II. Declarative Control and Truthful State** | Intent remains a versioned `PortMirror`; the provider always reads before planning; write success cannot set `Active`; observed direction/resources/usage are separate from spec; UID discovery and one-step reconciliation are idempotent. | **Pass** |
| **III. Evidence Integrity and Least Privilege** | AWS uses installation-controlled workload identity. IAM permits describes and UID-tagged mirror resource mutation only. Every provider write has a durable intent/outcome audit pair with structured provider identities. | **Pass; security review required for API, IAM, and audit-schema changes.** |
| **IV. Observable and Correlatable by Design** | Status exposes owned resources, last verification, active sessions, billing basis, and attributable bytes/loss only when measurable. Provider IDs stay structured and never become metric labels. | **Pass** |
| **V. Verification at Every Boundary** | Pure plan/match logic gets unit tests; schema and webhook behavior get contract tests; controller state transitions get envtest; the EC2 adapter gets fake-client tests; release requires a real AWS create/traffic/read-back/delete acceptance run. Selected acceptance prerequisites fail rather than skip. | **Pass** |
| **VI. Small, Phased, Reversible Delivery** | AWS alone is one vertical slice. No generic multi-cloud registry or dormant GCP type is introduced. Existing MikroTik manifests remain valid. Rollback requires deleting AWS PortMirrors with the new controller first, then verifying no UID-tagged resources remain. | **Pass** |

### Platform and security constraints

- No new privileged pod, Linux capability, host mount, or node access is
  introduced. The existing manager makes control-plane HTTPS calls only.
- API changes are additive within `v1alpha1`: a new enum value, an optional
  provider-specific scope, and optional status fields. Existing serialized
  MikroTik objects preserve their meaning.
- `deviceRef` changes from universally required to conditionally required by
  provider. CEL and exported webhook validation enforce exactly one credential
  model; reconcilers repeat validation for objects restored outside admission.
- The controller ServiceAccount is the workload-identity boundary. AWS access
  keys are absent from CRDs, Secrets, examples, logs, status, and metrics.
- An IAM review and manifest privilege review block the AWS milestone.

### Upgrade, rollback, and cleanup

Upgrade applies the regenerated CRD and webhook before creating an `AWSVPC`
object, then rolls the controller with workload identity. Existing MikroTik
objects continue reconciling throughout.

An older controller does not understand `AWSVPC` and cannot safely finalize its
resources. Rollback therefore has a hard precondition: delete all AWS
PortMirrors while the AWS-capable controller is healthy, wait for their
finalizers to clear, query EC2 for every recorded UID tag, and only then roll
back the binary and CRD. A provider outage blocks rollback cleanup rather than
abandoning billable resources.

Removing the feature permanently follows the same order. The target and source
ENIs are excluded from cleanup and must remain byte-for-byte unchanged.

## Project Structure

### Documentation (this feature)

```text
specs/003-cloud-fabric/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── aws-iam-policy.json
│   ├── aws-provider.md
│   └── crd-api.md
├── checklists/
│   └── requirements.md
└── tasks.md
```

### Source Code (repository root)

```text
api/v1alpha1/
└── portmirror_types.go              # AWS scope and observed status contract

internal/admission/
├── portmirror_webhook.go            # provider union and immutability
└── portmirror_webhook_test.go

internal/fabric/
├── provider.go                      # existing physical contract, unchanged
└── aws/
    ├── model.go                     # request, observation, mutation plan
    ├── plan.go                      # pure next-step and match logic
    ├── provider.go                  # EC2/STS/CloudWatch orchestration
    ├── clients.go                   # narrow SDK interfaces and adapters
    └── *_test.go

internal/controller/
├── portmirror_controller.go         # validated provider dispatch
├── portmirror_aws.go                # AWS read-plan-audit-apply state machine
├── portmirror_aws_test.go
└── portmirror_conflict_test.go       # overlapping ENI claim rules

internal/audit/
├── model.go                         # optional structured provider resources
└── model_test.go

internal/status/
├── conditions.go                    # closed AWS reasons
└── conditions_test.go

cmd/controller-manager/main.go       # explicit AWS provider construction
config/manager/manager.yaml           # workload-identity integration point
config/samples/                       # AWS PortMirror sample
test/contract/                        # generated schema/RBAC/telemetry checks
test/integration/                     # control-plane reconciliation
test/e2e/                             # opt-in real AWS acceptance
```

**Structure Decision**: Keep cloud fabric inside the existing API, controller,
and `internal/fabric` boundary. The AWS package owns AWS concepts and has no
Kubernetes client. The controller owns Kubernetes, contention, audit ordering,
status, and finalization. The existing physical `fabric.Provider` remains
unchanged rather than being weakened into a speculative least-common-
denominator cloud interface.

## Delivery Plan

### Milestone 1: Contract and safe dispatch

Add the AWS provider enum, typed scope, provider-conditional validation,
immutability, observed direction, provider-resource and usage status, generated
artifacts, sample, and tests. The controller must reject stored AWS objects
with no AWS provider wired; it must never fall through to device-secret
resolution.

The slice remains deployable for existing MikroTik users. AWS objects are
validated and truthfully report provider unavailable until Milestone 2.

### Milestone 2: AWS read and plan

Add narrow SDK interfaces, account/dependency verification, UID-tag discovery,
external-session detection, a provider observation model, and pure one-step
planning with exhaustive unit tests. Wire workload identity and read-only IAM.

At this milestone AWS status may describe dependencies and absence but cannot
mutate; it must not claim `Active`.

### Milestone 3: Audited realization and cleanup

Extend audit records with structured provider resources. Add deterministic
logical mutation keys and execute one planned create/delete per reconcile only
after its durable allowed record. Read back on later reconciles. Implement
reverse-order finalization and never release the finalizer while UID-tagged
resources remain or absence cannot be verified.

This is the first independently useful AWS vertical slice.

### Milestone 4: Activity, metering, and drift

Report active session count and billing basis. Add CloudWatch byte and skipped-
byte observations only with an attribution proof; otherwise preserve nil.
Exercise five-minute drift detection and no-op reconciliation.

### Milestone 5: Boundary and release evidence

Complete generated-artifact, envtest, IAM, manifest, and real AWS acceptance
evidence. Validate known packet receipt at the existing collector, external
session refusal, partial/lost-response convergence, audit outage behavior, and
zero-resource cleanup. Record the release evidence under the existing e2e
results convention.

## Verification Strategy

1. Run new pure plan tests against each empty, partial, matching, drifted,
   externally contended, and deleting resource graph.
2. Run admission and API tests before and after generated artifacts; ensure old
   MikroTik samples still validate.
3. Run controller envtest with an operation-recording AWS fake to prove the
   audit record precedes each write and a matching state produces no write.
4. Run `make manifests generate`, `make lint-fix`, `make test`, and
   `make verify`; generated drift is a failure.
5. Run opt-in AWS acceptance and archive the observed provider IDs, timestamps,
   packet receipt evidence, audit pairs, no-op call counts, and post-delete tag
   query. Missing selected prerequisites fail loudly.

## Complexity Tracking

No constitutional violation or exception is requested. The AWS-specific typed
path is intentional duplication at the provider boundary: it is smaller and
more reversible than a generic cloud abstraction with only one compliant
implementation.

## Post-Design Constitution Re-check

Phase 1 introduced no new exception. The data model preserves unknown versus
zero with pointers, the contract forbids inline credentials, the one-mutation
state machine makes audit ordering enforceable, external sessions prevent AWS
priority semantics from silently reducing coverage, and rollback is defined
before implementation. All six gates remain passed.
