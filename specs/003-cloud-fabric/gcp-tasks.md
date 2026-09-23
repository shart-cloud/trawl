---

description: "Evidence-gathering tasks for GCP packet mirroring feasibility"
---

# Tasks: GCP Packet Mirroring Feasibility

**Input**: [`gcp-research.md`](./gcp-research.md),
[`research.md`](./research.md), and the
[Trawl constitution](../../.specify/memory/constitution.md)

**Status**: Research backlog. These tasks do not authorize a GCP provider,
public API, controller path, cloud permission, or deployment artifact.

**Relationship to AWS**: This backlog is independent of the AWS implementation
in [`tasks.md`](./tasks.md). No task here blocks the AWS release, and completing
one or more tasks here does not make GCP an implementation-ready provider.

## Format: `[ID] [P?] Description`

- **[P]**: May run in parallel because it changes a separate research artifact
  and does not depend on another incomplete task in the same phase.
- Every task names an evidence artifact and a decision it must support. A list
  of links or successful API responses is not, by itself, proof of packet
  coverage or constitutional compliance.

## Research boundaries

- Do not add GCP values or fields to `api/`, provider code to `internal/`, cloud
  SDK dependencies to `go.mod`, RBAC or IAM manifests to `config/`, or dormant
  condition reasons.
- Run live experiments only in an isolated, non-production GCP project with an
  explicit operator opt-in, a bounded budget, an inventory of created
  resources, and a verified cleanup procedure.
- Do not enable mirroring on an existing workload used for any other purpose.
  The performance question must be answered with disposable reference
  workloads whose degradation is an expected part of the experiment.
- Once a live experiment is selected, missing identity, quota, topology, packet
  generator, collector, or metric access is a failure with a remedy, not a
  skipped or successful check.
- Preserve raw provider observations, packet counters, timestamps, machine
  types, zones, and test parameters. Do not reduce an unknown or missing value
  to zero.
- A recommendation to implement GCP requires the formal gate in
  `gcp-research.md`; completing this backlog cannot silently waive it.

## Phase 1: Freeze the questions and methods

**Purpose**: Make each live experiment answer a predeclared question instead of
exploring a cloud account until a favorable result appears.

- [x] T050 Recheck every GCP product name, launch stage, API version, quota, selector, metric, and pricing basis cited in `gcp-research.md` against current official Google Cloud documentation; add a dated review record and turn any changed claim into an explicit follow-up rather than silently retaining it
- [x] T051 [P] Write `specs/003-cloud-fabric/gcp-performance-plan.md` with the no-mirroring control, NSI direct-mode treatment, optional legacy treatment, machine generations, machine shapes, packet sizes, flow counts, directions, CPU loads, trial count, warm-up, measurement windows, and statistical comparison needed to test the source-side performance effect
- [x] T052 [P] Define pass/fail thresholds in `specs/003-cloud-fabric/gcp-performance-plan.md` for throughput, packet loss, latency, jitter, CPU, and application errors before running the experiment; map every threshold to Constitution Principle I and state whether any non-zero observed effect can pass without an approved exception
- [x] T053 [P] Write `specs/003-cloud-fabric/gcp-coverage-matrix.md` covering ingress allowed, ingress denied, egress allowed, egress denied, IPv4, IPv6, multi-NIC VMs, same-node GKE Pods with and without Intranode Visibility, cross-node Pods, every source zone, session-initiator direction, and coexistence with legacy VPC Packet Mirroring
- [x] T054 [P] Write `specs/003-cloud-fabric/gcp-control-plane-plan.md` that identifies the exact API resource and immutable identity for the consumer VPC, global firewall policy, mirroring rule, target secure-tag binding, endpoint-group association, security profile chain, deployment group, zonal deployment, forwarding rule, and collector backend
- [x] T055 [P] Add failure-injection cases to `specs/003-cloud-fabric/gcp-control-plane-plan.md` for duplicate or occupied priorities, concurrent rule writers, a lost create response, stale reads, rule replacement, IP reuse, secure-tag rebinding, endpoint/profile rewiring, partial zonal deployment, and deletion when read or write authorization has been revoked
- [x] T056 [P] Write `specs/003-cloud-fabric/gcp-collector-plan.md` defining how a GENEVE/UDP 6081 packet reaches Suricata and Zeek through an instance-group-backed internal passthrough Network Load Balancer, including decapsulation, inner-packet fidelity, VPC identity metadata, health checks, zone affinity, duplicate detection, overload behavior, and collector-side receipt counters
- [x] T057 [P] Write `specs/003-cloud-fabric/gcp-identity-plan.md` with separate least-privilege models for GKE Workload Identity Federation and projected-token federation from Talos or another self-managed Kubernetes cluster; enumerate consumer and producer project permissions, token audiences, impersonation boundaries, and proof that no service-account key file is required
- [x] T058 [P] Write `specs/003-cloud-fabric/gcp-observability-plan.md` mapping provider metric type, monitored-resource dimensions, one-minute batching, retention, reset behavior, missing samples, rule attribution, per-zone collector counters, and every independent billing unit into the pointer-preserving status semantics already required by `spec.md`

**Checkpoint**: Every proposed live mutation, expected observation, failure
case, cleanup step, and decision threshold is written down and reviewed before
an isolated GCP project is changed.

---

## Phase 2: Run isolated provider experiments

**Purpose**: Replace documentation-based inference with reproducible evidence
at the packet, workload, control-plane, and cleanup boundaries. These are
investigations, not release tests for a supported provider.

- [ ] T059 Exercise `gcp-performance-plan.md` in an isolated project and record the complete control and treatment results in `test/e2e/results/gcp-packet-mirroring-performance.md`, including raw Cloud Monitoring query windows and enough workload-generator output to distinguish provider impact from collector saturation
- [ ] T060 [P] Exercise the selector and direction rows in `gcp-coverage-matrix.md` with distinctive bidirectional flows and record sent, mirrored, dropped, and collector-received packet counts in `test/e2e/results/gcp-packet-mirroring-coverage.md`; explicitly record denied-ingress and session-direction blind spots rather than treating them as expected omissions outside the result
- [ ] T061 [P] Exercise the GENEVE collector plan in every selected source zone and record inner-packet hashes or bounded byte comparisons, VPC metadata, duplicate counts, collector restarts, unhealthy backends, a missing same-zone deployment, and recovery in `test/e2e/results/gcp-geneve-collector.md`
- [ ] T062 Exercise the control-plane failure cases in a dedicated global network firewall policy and record before/after resource inventories, API operation identifiers, observed priority behavior, ownership metadata, and zero-leftover cleanup in `test/e2e/results/gcp-control-plane-ownership.md`; the 2026-09-21 standalone-project attempt stopped at the measured organization-membership prerequisite and does not complete this task
- [ ] T063 [P] Validate both applicable workload-identity paths without static keys, capture the effective permission set and denied unrelated operations, redact tokens and project-sensitive values, and record the result in `test/e2e/results/gcp-workload-identity.md`
- [ ] T064 [P] Compare provider-side mirrored and dropped metrics with packet-generator and collector counters over delayed, zero-traffic, loss, reset, and unavailable windows; record attribution limits and billing units without currency estimates in `test/e2e/results/gcp-observability.md`

**Checkpoint**: The evidence shows what happened to the original workload,
which packets reached the analyzers, which packets were absent, what provider
state remained after cleanup, and which measurements could not be attributed.
An API reporting `ACTIVE` or a healthy load-balancer backend is not sufficient.

---

## Phase 3: Decide, do not drift into implementation

**Purpose**: Make one explicit governance decision from the evidence.

- [ ] T065 Update `gcp-research.md` with the measured results, deviations from documented behavior, unresolved unknowns, evidence links, and a line-by-line disposition of every item in its implementation gate
- [ ] T066 Review the evidence against all six constitutional principles and choose exactly one outcome: remain blocked with a dated re-evaluation trigger; propose a scoped, owned, expiring exception with compensating controls; or propose a constitutional amendment with compatibility and rollback consequences
- [ ] T067 If and only if T066 authorizes implementation, start a new GCP-specific Spec Kit feature with its own specification, plan, data model, contracts, security review, tasks, and real-GCP acceptance boundary; do not append GCP API or controller work to the AWS task list
- [ ] T068 If T066 remains blocked, update `docs/src/content/docs/roadmap.md` with the measured reason and the exact provider-documentation change, product capability, or future review date that would justify reopening the decision

**Final checkpoint**: The repository either contains a separately authorized
GCP feature specification or continues to say, with current evidence, why GCP
is blocked. It never contains a half-supported provider whose presence in the
API could be mistaken for packet coverage.

## Dependencies and execution order

```text
T050
 ├─> T051 -> T052 -> T059
 ├─> T053 ----------> T060
 ├─> T054 -> T055 -> T062
 ├─> T056 ----------> T061
 ├─> T057 ----------> T063
 └─> T058 ----------> T064

T059-T064 -> T065 -> T066 -> exactly one of T067 or T068
```

T051, T053, T054, T056, T057, and T058 may be drafted in parallel after T050.
T059-T064 may run in parallel only when their isolated resources, quotas,
traffic generators, and cleanup scopes do not overlap. T065 waits for every
selected experiment and must list any experiment deliberately left unselected
as an unresolved limitation.
