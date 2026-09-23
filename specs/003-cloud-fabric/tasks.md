---

description: "Dependency-ordered implementation tasks for AWS cloud fabric"
---

# Tasks: AWS Cloud Fabric

**Input**: Design documents from `/specs/003-cloud-fabric/`

**Prerequisites**: [plan.md](./plan.md), [spec.md](./spec.md),
[research.md](./research.md), [data-model.md](./data-model.md),
[contracts/](./contracts/), [quickstart.md](./quickstart.md)

**Tests**: Required by the specification and Constitution Principle V. For each
behavior task, write and run the named test against the unfixed implementation
first and record that it fails for the intended reason.

**Organization**: Tasks are grouped by user story. The foundational contract is
shared; each later phase has an independently runnable acceptance boundary.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: May run in parallel because it changes different files and has no
  dependency on another incomplete task in the same group.
- **[Story]**: Maps the task to a prioritized story in `spec.md`.

## Phase 1: Setup

**Purpose**: Add the one external dependency set and verify its supported
credential path before source work starts.

- [ ] T001 Add pinned AWS SDK for Go v2 config, EC2, STS, and CloudWatch modules to `go.mod` and `go.sum`, then prove `go mod tidy` introduces no unrelated dependency drift
- [ ] T002 [P] Validate `specs/003-cloud-fabric/contracts/aws-iam-policy.json` as JSON and review every listed action against the current AWS EC2 service-authorization reference in `specs/003-cloud-fabric/research.md`

---

## Phase 2: Foundational Contract

**Purpose**: Establish the provider-discriminated API, immutable cleanup scope,
structured audit identity, and closed condition vocabulary used by every story.

**Critical**: No AWS provider mutation may be implemented until this phase and
its generated-artifact checks pass.

- [x] T003 [P] Add failing AWS/MikroTik provider-union, exact-ID, credential-forbidden, and immutable-scope tests to `internal/admission/portmirror_webhook_test.go`
- [x] T004 Implement `AWSVPC`, `AWSMirrorScope`, provider-conditional `deviceRef`, exact AWS identifier validation, and AWS scope/target immutability in `api/v1alpha1/portmirror_types.go` and `internal/admission/portmirror_webhook.go`
- [x] T005 [P] Add failing structured provider-resource audit encoding, sanitization, and stable-key tests to `internal/audit/model_test.go`
- [x] T006 Extend the additive `trawl.audit/v1` record with bounded structured provider resources in `internal/audit/model.go` without adding provider IDs to indexed labels
- [ ] T007 [P] Add failing completeness and behavior cases for AWS provider, identity, dependency, external-conflict, ambiguity, throttling, and authorization reasons to `internal/status/conditions_test.go`
- [x] T008 Add every AWS reason to the closed enum and `AllReasons()` in `internal/status/conditions.go`
- [x] T009 Add failing deepcopy and schema assertions for optional AWS scope and provider status fields to `test/contract/generated_artifacts_test.go`
- [x] T010 Run `make manifests generate` to regenerate `config/crd/bases/trawl.cloud_portmirrors.yaml` and `api/v1alpha1/zz_generated.deepcopy.go`, then make the T003 and T009 contract tests pass without hand-editing generated files

**Checkpoint**: Existing MikroTik examples still validate, AWS objects cannot
carry inline/static credentials, and provider/scope changes that could orphan
resources are rejected.

---

## Phase 3: User Story 1 — Mirror AWS ENI Traffic (Priority: P1) MVP

**Goal**: Realize and clean up one or more exact ENI sessions into an existing
target through workload identity, with truthful read-back and per-mutation
audit ordering.

**Independent Test**: In an AWS test account, create a declaration for known
ENIs and target, receive a distinctive known flow, observe the complete AWS
resource graph and `Active`, delete it, and prove zero UID-owned resources while
the original ENIs and target remain unchanged.

### Tests for User Story 1

- [ ] T011 [P] [US1] Add failing table tests for empty, partial, matching, duplicate, stale-source, wrong-target, wrong-direction, and deleting AWS graphs in `internal/fabric/aws/plan_test.go`
- [ ] T012 [P] [US1] Add failing deterministic client-token, ownership-tag, logical-key, and desired-fingerprint tests in `internal/fabric/aws/model_test.go`
- [x] T013 [P] [US1] Add failing paginated STS/EC2 observation tests, including incomplete-page and account-mismatch cases, in `internal/fabric/aws/provider_test.go`
- [x] T014 [P] [US1] Add failing one-call apply tests for filter, rule, and session create/delete operations in `internal/fabric/aws/provider_test.go`
- [ ] T015 [US1] Add failing reconciliation tests proving read-before-write, durable audit-before-each-write, no `Active` after a write response, partial convergence, no-op stability, and finalizer retention in `internal/controller/portmirror_aws_test.go`
- [x] T016 [P] [US1] Add an opt-in acceptance test that fails loudly on selected-but-missing AWS prerequisites in `test/e2e/portmirror_aws_test.go`

### Implementation for User Story 1

- [x] T017 [P] [US1] Define Kubernetes-free AWS request, observation, owned-resource, mutation, and error-category models in `internal/fabric/aws/model.go`
- [x] T018 [US1] Implement deterministic full-graph matching and one-next-mutation create/delete planning in `internal/fabric/aws/plan.go`
- [x] T019 [P] [US1] Define narrow EC2 and STS interfaces plus AWS SDK for Go v2 adapters and pagination helpers in `internal/fabric/aws/clients.go`
- [x] T020 [US1] Implement STS account verification, exact dependency reads, UID-tag discovery, and authoritative complete observations in `internal/fabric/aws/provider.go`
- [x] T021 [US1] Implement exactly-one-call mutation application with create-time ownership tags, deterministic idempotency tokens, full-packet sessions, and reverse-order deletion in `internal/fabric/aws/provider.go`
- [x] T022 [US1] Split provider dispatch in `internal/controller/portmirror_controller.go` and implement the AWS read-plan-audit-apply-read lifecycle in `internal/controller/portmirror_aws.go` without changing the existing physical provider interface
- [x] T023 [US1] Record observed direction, STS-derived provider identity, sorted provider resources, and current verification time from AWS reads in `internal/controller/portmirror_aws.go`
- [x] T024 [US1] Wire the AWS provider explicitly through workload-identity default credentials in `cmd/controller-manager/main.go`, returning a closed provider-unavailable status when it cannot be constructed
- [x] T025 [P] [US1] Add an AWS `PortMirror` example with no credential material to `config/samples/trawl_v1alpha1_portmirror_aws.yaml`
- [ ] T026 [US1] Add envtest coverage for AWS admission, finalizer persistence, audited partial convergence, drift, and verified deletion in `test/integration/portmirror_aws_test.go`
- [ ] T027 [US1] Complete the real create, known-packet receipt, no-op resync, drift recovery, and zero-leftover deletion flow in `test/e2e/portmirror_aws_test.go`

**Checkpoint**: User Story 1 is a usable AWS vertical slice. Every write has a
stable audit pair; `Active` is provider-read truth; cleanup cannot abandon a
session or delete a dependency.

---

## Phase 4: User Story 2 — See Mirroring Activity and Metering (Priority: P2)

**Goal**: Show active session usage and attributable mirrored/lost volume while
preserving unmeasured versus measured zero and never estimating money.

**Independent Test**: Generate a known traffic interval, inspect session count,
billing basis, measurement window, mirrored/skipped values where attribution is
proved, and verify delayed or aggregate-only metrics remain nil rather than
zero.

### Tests for User Story 2

- [ ] T028 [P] [US2] Add failing pointer-semantics, billing-basis, measurement-window, and schema tests for usage status in `api/v1alpha1/portmirror_types_test.go` and `test/contract/generated_artifacts_test.go`
- [ ] T029 [P] [US2] Add failing attribution tests for one declaration, two declarations on one instance, an external mirrored ENI, delayed metrics, reset metrics, and measured zero in `internal/fabric/aws/metrics_test.go`
- [ ] T030 [P] [US2] Add failing CloudWatch pagination/window/query tests behind the narrow client interface in `internal/fabric/aws/provider_test.go`
- [ ] T031 [US2] Add failing reconciliation tests that preserve last known observations as stale and never turn unavailable byte counters into zero in `internal/controller/portmirror_aws_test.go`

### Implementation for User Story 2

- [ ] T032 [US2] Add `ProviderResourceStatus` and pointer-preserving `MirrorUsageStatus` types and markers to `api/v1alpha1/portmirror_types.go`, then regenerate with `make manifests generate`
- [ ] T033 [US2] Implement the instance-level CloudWatch attribution proof and measurement-window model in `internal/fabric/aws/metrics.go`
- [ ] T034 [US2] Extend the narrow CloudWatch client and fetch EC2 mirror/skip metrics only for attributable instances in `internal/fabric/aws/clients.go` and `internal/fabric/aws/provider.go`
- [ ] T035 [US2] Project observed active sessions, `ActiveSessionHour`, attributable byte pointers, scope, and freshness conditions into status in `internal/controller/portmirror_aws.go`
- [ ] T036 [P] [US2] Add contract checks that account, ENI, instance, target, and provider-resource IDs never appear as telemetry labels in `test/contract/telemetry_test.go`
- [ ] T037 [US2] Extend `test/e2e/portmirror_aws_test.go` with known traffic, measured-zero, and unavailable-or-aggregate metric acceptance cases

**Checkpoint**: User Story 2 reports operational usage without presenting an
aggregate as declaration-specific or an unknown as zero.

---

## Phase 5: User Story 3 — Prevent Conflicting Cloud Claims (Priority: P3)

**Goal**: Produce one stable older winner for overlapping Kubernetes claims and
refuse provider state owned outside Trawl without mutating either incumbent.

**Independent Test**: Reconcile overlapping claims in both orders and an ENI
with an external session; only the older non-external claim may write. Disjoint
ENIs under the same account and target both become active.

### Tests for User Story 3

- [ ] T038 [P] [US3] Add failing older-wins, UID tie-break, overlapping-set, disjoint-set, incumbent-deletion, and no-provider-call tests in `internal/controller/portmirror_conflict_test.go`
- [x] T039 [P] [US3] Add failing tests that any unowned session on a requested ENI yields `ExternalSourceConflict` and no mutation plan in `internal/fabric/aws/plan_test.go`
- [ ] T040 [US3] Add failing repeated-reconcile tests that external and younger conflicts never churn audit or provider writes in `internal/controller/portmirror_aws_test.go`

### Implementation for User Story 3

- [ ] T041 [US3] Generalize contention in `internal/controller/portmirror_controller.go` so MikroTik still contends by immutable `deviceRef` while AWS contends by intersecting exact ENI sets using the existing creation-time/UID winner rule
- [ ] T042 [US3] Refuse unowned AWS sessions before filter creation and report their observed IDs only in structured status/audit detail in `internal/fabric/aws/plan.go` and `internal/controller/portmirror_aws.go`
- [ ] T043 [US3] Extend `test/integration/portmirror_aws_test.go` with overlapping and disjoint claims, stable winner ordering, and acquisition only after incumbent cleanup is verified
- [ ] T044 [US3] Extend `test/e2e/portmirror_aws_test.go` with an isolated external-session test proving zero Trawl mutations and byte-for-byte preservation of the external session

**Checkpoint**: User Story 3 prevents duplicate billable claims and respects
mirroring managed outside Trawl without using shared credentials as a false
conflict boundary.

---

## Phase 6: Polish and Cross-Cutting Release Gates

**Purpose**: Prove compatibility, least privilege, rollback safety, and the full
acceptance outcome before release.

- [ ] T045 [P] Verify the IAM template permits only identity, describe, metrics, and tagged Traffic Mirroring resource operations and record the security review in `specs/003-cloud-fabric/contracts/aws-iam-policy.json`
- [ ] T046 [P] Add a rollback rehearsal that refuses downgrade while an AWS PortMirror or UID-tagged resource remains to `test/e2e/portmirror_aws_test.go`
- [ ] T047 Exercise `specs/003-cloud-fabric/quickstart.md` in an isolated AWS account and save packet, audit, no-op, drift, contention, and cleanup evidence under `test/e2e/results/`
- [ ] T048 Run `make lint-fix`, `make test`, `make verify`, `make security`, and `git diff --check`, treating every failure or skipped required check as release-blocking
- [ ] T049 Review `specs/003-cloud-fabric/spec.md`, `plan.md`, `research.md`, `data-model.md`, `contracts/`, and `quickstart.md` against the implemented API and update stale claims before marking the feature complete

---

## Dependencies and Execution Order

### Phase dependencies

- **Setup (Phase 1)** starts immediately.
- **Foundational Contract (Phase 2)** depends on T001 and blocks every AWS
  mutation.
- **User Story 1 (Phase 3)** depends on Phase 2 and delivers the provider MVP.
- **User Story 2 (Phase 4)** depends on User Story 1's authoritative observation
  and adds activity/metering without changing realization.
- **User Story 3 (Phase 5)** depends on User Story 1's provider path; its
  Kubernetes conflict work can proceed in parallel with User Story 2.
- **Release Gates (Phase 6)** depend on every story selected for the release.

### User story dependency graph

```text
Setup -> Foundation -> US1 AWS mirror lifecycle -> US2 usage
                                       └--------> US3 contention
US1 + US2 + US3 -> Release gates
```

### Within each story

- Add and run the failing tests before implementation.
- Implement pure model/planning before SDK orchestration.
- Complete provider reads before writes.
- Complete durable audit ordering before enabling writes.
- Complete controller status/finalization before integration and e2e.
- Never set `Active` from a fake write response; the test must provide a later
  matching observation.

## Parallel Opportunities

### User Story 1

After the foundational API lands, T011-T014 and T016 touch independent test
files or concerns and may proceed together. T017 and T019 can then proceed in
parallel; T018 depends on T017, while T020 depends on T019. Controller work
starts after planner and provider observation contracts stabilize.

```text
Track A: T011 -> T017 -> T018
Track B: T013 + T014 -> T019 -> T020 -> T021
Track C: T016 -> T027
Join:    T015 -> T022 -> T023 -> T024 -> T026
```

### User Story 2

T028-T030 may proceed together. T033 and T034 then implement the pure and SDK
halves in separate files before joining at T035.

```text
Track A: T028 -> T032
Track B: T029 -> T033
Track C: T030 -> T034
Join:    T031 -> T035 -> T037
```

### User Story 3

T038 and T039 may proceed together. Kubernetes contention (T041) and provider
external contention (T042) are separate until integration at T043-T044.

```text
Track A: T038 -> T041
Track B: T039 -> T042
Join:    T040 -> T043 -> T044
```

## Implementation Strategy

### MVP first

1. Complete Setup and Foundational Contract.
2. Complete User Story 1 including the external-session safety check needed
   before any AWS mutation.
3. Stop and run its independent real-AWS test.
4. Do not call it release-ready until the security and cleanup portions of the
   final phase pass.

### Incremental delivery

1. **US1** proves exact ENI mirroring and safe cleanup.
2. **US2** adds truthful activity and metering without changing packet paths.
3. **US3** makes multi-declaration and externally managed state stable.
4. The release gate ties all three to real provider and packet evidence.

GCP implementation is not a parallel opportunity in this task list.
Introducing GCP API types, dependencies, interfaces, or placeholders is out of
scope until a new specification passes the passive-traffic gate. Bounded
research and isolated evidence-gathering work is tracked separately in
[`gcp-tasks.md`](./gcp-tasks.md); completing that backlog does not itself
authorize implementation.
