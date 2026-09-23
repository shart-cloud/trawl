# Feature Specification: Declarative Cloud Packet Mirroring

**Feature Branch**: `[003-cloud-fabric]`

**Created**: 2026-09-20

**Status**: Ready for Planning

**Input**: User description: "Add cloud tap features, with AWS first."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Mirror AWS ENI Traffic (Priority: P1)

As an operator, I can declare traffic mirroring from one or more exact AWS
network interfaces to an existing collector target, so that cloud workload
traffic reaches Trawl's analyzers without imperative cloud-console changes.

**Why this priority**: AWS provides a stable packet-mirroring service and is the
first independently useful cloud provider. Delivering it proves that the
existing `PortMirror` lifecycle can govern infrastructure beyond a physical
switch without weakening its audit or cleanup guarantees.

**Independent Test**: In an AWS test environment, declare a mirror for known
source interfaces and an existing collector, send known traffic through every
source, verify that the cloud provider reports every requested session and that
the collector receives the traffic, then delete the declaration and verify
that every resource Trawl created is gone while the pre-existing collector
remains.

**Acceptance Scenarios**:

1. **Given** an authorized installation identity, exact source interface identifiers, and a reachable collector target in one region, **When** an operator creates the mirror declaration, **Then** every source is mirrored in the requested direction and the resource reports `Active` only after the provider reports the complete requested configuration.
2. **Given** an active AWS mirror, **When** the declaration is deleted, **Then** all sessions and supporting filter resources owned by that declaration are removed before deletion completes, and the collector target is not removed or altered.
3. **Given** multiple source interfaces and a provider failure after only some sessions were created, **When** reconciliation continues, **Then** the resource reports the observed partial state rather than `Active`, retries safely without duplicating sessions, and deletion can still remove every owned resource.
4. **Given** an unavailable audit ledger, **When** a provider-side change would otherwise be made, **Then** no cloud mutation occurs and existing mirrored and production traffic continue unaffected.

---

### User Story 2 - See Mirroring Activity and Metering (Priority: P2)

As an operator, I can see the provider resources, current mirroring activity,
and provider billing basis associated with a declaration, so that cloud
mirroring cannot generate traffic or spend invisibly.

**Why this priority**: A cloud mirror can remain billable even when nobody is
receiving useful traffic. Trawl must expose provider-observed activity without
inventing a monetary estimate it cannot calculate truthfully.

**Independent Test**: Generate a known interval of traffic for an active mirror
and verify that status identifies the provider resources and metering basis,
reports attributable mirrored and skipped or dropped volume when the provider
offers it, and distinguishes unavailable measurements from measured zero.

**Acceptance Scenarios**:

1. **Given** an active mirror, **When** an operator reads its status, **Then** they can identify every provider-side resource owned by the declaration, the verified sources and target, the metering basis, and when those observations were last refreshed.
2. **Given** a provider that exposes attributable mirrored-byte measurements, **When** traffic is mirrored, **Then** status reports the observed byte count and measurement window rather than a currency estimate.
3. **Given** unavailable, delayed, or insufficiently attributable provider metrics, **When** status is updated, **Then** volume remains explicitly unmeasured rather than being reported as zero.
4. **Given** provider-reported skipped or dropped mirror traffic, **When** status is updated, **Then** that loss is visible separately from successfully mirrored volume.

---

### User Story 3 - Prevent Conflicting Cloud Claims (Priority: P3)

As an operator, I receive one stable winner when two declarations claim the
same cloud source, so that Trawl does not create duplicate billable mirrors or
indefinitely rewrite provider configuration.

**Why this priority**: Cloud credentials commonly cover a whole account, so
credential identity is not a valid contention boundary. The claim
must follow the source being mirrored while preserving the existing rule that
an incumbent is never disrupted by a younger declaration.

**Independent Test**: Create two declarations that overlap on one exact source,
reconcile them repeatedly in both orders, and verify that only the older claim
mutates the provider while the younger reports the conflict and makes no
provider calls.

**Acceptance Scenarios**:

1. **Given** two declarations that claim the same exact cloud source, **When** both reconcile, **Then** the older claim retains it, the younger claim reports a source conflict, and the provider receives no mutation from the younger claim.
2. **Given** two declarations that use the same workload identity but claim disjoint sources, **When** both reconcile, **Then** both can become active independently.
3. **Given** a conflicted younger declaration, **When** the incumbent is deleted and its provider resources are verified absent, **Then** the younger declaration may acquire the source on a later reconciliation.
4. **Given** a source already has a traffic-mirror session not owned by this declaration, **When** the declaration reconciles, **Then** it reports an external source conflict and makes no provider mutation, because AWS session ordering could otherwise divert traffic from either mirror.

### Edge Cases

- A provider accepts a create or delete request but its read API remains
  eventually consistent. The resource remains pending or degraded until
  read-back confirms reality and retries do not create duplicate resources.
- One AWS declaration expands to several provider sessions and only a subset
  succeeds. Status records the subset, `Active` remains false, and cleanup
  discovers owned resources rather than relying only on the last successful
  response.
- A source, target, or Trawl-owned provider resource is deleted outside Trawl.
  Absence is reported as drift or a missing dependency, not as health.
- Provider metrics are delayed, reset, unavailable, or aggregated too broadly
  to attribute to one declaration. Status preserves unmeasured versus zero and
  states the measurement window and scope.
- Provider authorization is revoked after configuration. Existing production
  traffic is unaffected, status stops making current verification claims, and
  deletion retains the resource until cleanup can be verified.
- A deletion is requested during a provider outage. The cleanup guard remains,
  the resource says why deletion is blocked, and no pre-existing collector is
  touched.
- Two declarations use one account identity but disjoint sources.
  They are not considered conflicting merely because their credentials or
  administrative scope are shared.
- A declaration mixes sources from different accounts or regions.
  It is refused rather than partially applied.
- A requested direction or traffic family is not supported by the selected
  provider or source. The request is refused before any provider mutation.
- Trawl restarts after a provider mutation but before recording the outcome.
  Reconciliation discovers resources by durable ownership identity, reads them
  back, and records a truthful outcome without duplicating them.
- An AWS source already participates in a session not owned by the declaration.
  The declaration reports an external conflict and does not add or reprioritize
  sessions it does not own.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Operators MUST use the existing `PortMirror` resource to declare
  physical and cloud mirroring; creating a cloud mirror MUST NOT require a new
  tap kind or make `NetworkTap` responsible for provider-side mutations.
- **FR-002**: The system MUST support AWS VPC Traffic Mirroring for exact source
  network interfaces and a pre-existing collector target within one account and
  region per declaration.
- **FR-003**: Cloud-provider selection and the provider account, region, and
  collector identity used for cleanup MUST be immutable for the
  lifetime of a declaration.
- **FR-004**: Cloud API access MUST use installation-controlled, platform-issued
  workload identity. A resource author MUST NOT be able to provide long-lived
  cloud access keys in the declaration.
- **FR-005**: The effective cloud permissions MUST be limited to reading the
  named dependencies and metrics and creating, observing, changing, and
  deleting packet-mirroring resources. They MUST NOT grant unrelated compute,
  routing, firewall, or workload mutation.
- **FR-006**: Source and collector references MUST be exact provider resource
  identities. Dynamic tag, label, group, or subnet selection is out of scope
  for this feature.
- **FR-007**: Each declaration MUST copy all provider-supported traffic for its
  selected sources and direction. User-defined provider filters are out of
  scope; any filter required by a provider MUST be owned by the declaration and
  MUST NOT silently narrow coverage.
- **FR-008**: The existing direction values `Both`, `Ingress`, and `Egress`
  MUST retain their observable meaning for AWS. An
  unsupported direction MUST be refused before mutation.
- **FR-009**: Every provider-side create, update, and delete attempt MUST be
  preceded by a durable audit record and followed by a succeeded or failed
  outcome record containing enough provider resource identity to reconstruct
  what changed.
- **FR-010**: If the audit ledger cannot accept the prerequisite record, the
  provider mutation MUST NOT occur. This failure MUST NOT interrupt, redirect,
  or otherwise affect production traffic or an already active mirror.
- **FR-011**: A declaration MUST report `Active` only after provider read-back
  confirms every requested source, target, direction, and owned supporting
  resource for the current generation.
- **FR-012**: Provider write success without confirming read-back MUST leave the
  declaration pending or degraded rather than active.
- **FR-013**: Reconciliation MUST be idempotent. A configuration that already
  matches MUST produce no provider mutation, and retries after partial success
  MUST not duplicate provider resources.
- **FR-014**: Provider resources created for a declaration MUST carry a durable
  ownership identity derived from the declaration UID so they can be found
  after controller restarts, partial writes, or lost responses.
- **FR-015**: Deleting a declaration MUST remove every provider resource it
  owns and verify their absence before allowing deletion to complete.
- **FR-016**: Cleanup MUST NOT delete or change pre-existing source, collector,
  network, load-balancer, or workload resources.
- **FR-017**: Failed or unverifiable cleanup MUST retain the declaration and
  explain what remains, because releasing it would abandon ongoing mirroring
  and potentially ongoing billing.
- **FR-018**: Out-of-band deletion or modification MUST become visible without
  an operator editing the declaration, and the system MUST converge safely when
  the desired state remains achievable.
- **FR-019**: Contention MUST be decided by overlapping exact cloud sources,
  not by a shared credential, account, region, or collector reference.
- **FR-020**: When declarations overlap, the older claim MUST retain the source
  and the younger claim MUST make no provider mutation until the incumbent has
  been deleted and its provider resources are verified absent.
- **FR-021**: A source with any pre-existing traffic-mirror session not owned by
  the declaration MUST be treated as externally contended. Trawl MUST NOT
  modify, delete, or reorder that session or create a competing session.
- **FR-022**: Status MUST report provider-observed sources, target, direction,
  owned provider resource identities, metering basis, and last verification
  time separately from desired state.
- **FR-023**: Where the provider exposes volume attributable to the declaration,
  status MUST report mirrored bytes, skipped or dropped bytes when available,
  the measurement window, and the time it was observed.
- **FR-024**: Missing, delayed, reset, or insufficiently attributable metrics
  MUST be represented as unmeasured rather than zero.
- **FR-025**: Status and telemetry MUST NOT report a monetary cost estimate.
  They MAY report provider-observed usage units and the provider's documented
  billing basis.
- **FR-026**: Cloud resource identifiers, account identifiers, and
  source identifiers MUST remain structured status or audit fields and MUST NOT
  become unbounded metric labels.
- **FR-027**: AWS provider failures, throttling, eventual consistency,
  authorization loss, and dependency absence MUST use bounded retries and
  actionable, low-cardinality condition reasons.
- **FR-028**: Cloud-provider configuration MUST remain independent from the
  `NetworkTap` that receives mirrored packets. The operator is responsible for
  declaring the receiving tap separately, and failure in one resource MUST NOT
  cause the other to claim a state it did not observe.

### Key Entities

- **Cloud mirror declaration**: One `PortMirror` desired state selecting a
  provider, exact sources, a pre-existing collector target, direction, and an
  immutable cloud scope. It owns only the provider mirroring resources created
  to realize that request.
- **Cloud source**: An exact AWS network-interface identity whose traffic is
  copied. It is also the unit of contention
  between declarations.
- **Collector target**: Pre-existing provider infrastructure that receives
  mirrored packets. Trawl may reference and verify it but does not provision,
  alter, or delete it in this feature.
- **Provider mirror resource**: A provider-side session, policy, or required
  supporting filter created and owned by one declaration. Its ownership is
  durable across restarts and partial failures.
- **Workload identity**: Installation-controlled cloud identity used by the
  controller. It is not selected or populated with credentials by a
  `PortMirror` author.
- **Usage observation**: Provider-reported mirroring activity with value,
  unit, attribution scope, measurement window, and observation time. Absence
  means unmeasured, not zero.
- **Source claim**: The stable ownership decision for an exact source when two
  declarations overlap. The older declaration is the incumbent.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In provider acceptance tests, 100% of successful AWS
  creates deliver known traffic from every declared source and report active
  only after the provider reports the complete requested configuration.
- **SC-002**: In provider acceptance tests, 100% of deleted declarations leave
  zero owned mirror sessions, policies, and supporting filters, while every
  pre-existing source and collector resource remains unchanged.
- **SC-003**: Across ten reconciliation cycles of an already matching AWS
  mirror, the provider receives zero mutating calls.
- **SC-004**: Every attempted provider mutation in the acceptance evidence has
  one preceding allowed audit record and one succeeded or failed outcome, and
  no mutation occurs during an injected audit-ledger outage.
- **SC-005**: In partial-success and lost-response tests, reconciliation creates
  zero duplicate provider resources and cleanup removes 100% of resources
  carrying the declaration's ownership identity.
- **SC-006**: An out-of-band provider change becomes visible in resource status
  within six minutes, and the resource never reports active while provider
  read-back differs from the declaration.
- **SC-007**: For two declarations sharing at least one source, exactly one
  declaration makes provider mutations across ten reconciliation cycles; for
  two declarations sharing only an identity or collector, both can become
  active. A source with an external session receives zero Trawl mutations.
- **SC-008**: After known mirrored traffic, AWS status identifies the active
  session count and any attributable mirrored or skipped volume the provider
  exposes; unavailable or aggregate-only volume remains unmeasured.
- **SC-009**: In metric-unavailable and metric-delay tests, 100% of unavailable
  measurements remain explicitly unmeasured and none are rendered as measured
  zero.
- **SC-010**: During injected controller, audit, metrics, and provider API
  failures, monitored production traffic completes without interruption caused
  by Trawl and existing provider mirrors are not torn down as a recovery action.
- **SC-011**: A permissions review finds no effective permission to mutate
  unrelated workloads, routes, firewalls, load balancers, source interfaces,
  or collector infrastructure.

## Assumptions

- The operator provisions cloud networking and collector infrastructure before
  creating a cloud mirror. This feature configures mirroring into that
  collector; it does not build the collector path.
- The collector ultimately delivers packets to an interface watched by a
  separately declared `NetworkTap`. There is deliberately no API reference
  between the two resources.
- AWS sources and targets are in one account and region per declaration.
- The installation has AWS workload identity configured for the
  controller and has enabled the provider monitoring service needed for usage
  observations.
- Exact AWS network interfaces are sufficient for the first independently
  useful provider slice. Dynamic subnet, tag, group, and cross-account
  selection require separate
  specifications because they can expand the mirrored set without a resource
  edit.
- User-selectable packet filters are deferred. The first release mirrors all
  provider-supported traffic in the selected direction so coverage cannot be
  narrowed by an implicit provider default.
- Azure Virtual Network TAP is out of scope while attaching or removing a
  source can interrupt production networking, which conflicts with the
  project's passive and fail-open requirement.
- GCP packet mirroring is deferred. Both currently documented GCP mirroring
  paths can reduce source packet-processing performance, so neither currently
  satisfies the project's passive-traffic requirement. The native resource
  path and its additional limitations are recorded in
  [`gcp-research.md`](gcp-research.md).
- Provider-reported usage is operational evidence, not billing truth. Pricing,
  discounts, credits, and currency conversion remain outside Trawl.

## Out of Scope

- Azure Virtual Network TAP.
- GCP Packet Mirroring and Network Security Integration until a provider path
  can meet the passive-traffic requirement or the constitution changes.
- Provisioning or deleting collector virtual machines, load balancers,
  forwarding rules, networks, routes, or source workloads.
- Dynamic source selection by subnet, tag, label, managed group, or
  account-wide query.
- Cross-account, cross-region, or organization-wide mirroring.
- User-defined packet filters, packet truncation, sampling, or provider session
  priority.
- Monetary cost estimation, budgets, alerts, or billing-export ingestion.
- Cloud flow-log ingestion; that is a separate late-event workstream.
- A new `NetworkTap` source type or automatic coupling between `PortMirror` and
  `NetworkTap`.
