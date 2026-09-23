# GCP Packet Mirroring Control-Plane Plan

**Date**: 2026-09-21

**Task**: T054, T055

**Status**: Ownership and failure-injection design; standalone-project preflight
failed on 2026-09-21

## Objective

Determine whether one future `PortMirror` can own a narrow, recoverable NSI
configuration without owning or destabilizing the consumer network, global
firewall policy, endpoint/profile chain, or producer infrastructure.

This plan tests the candidate boundary: Trawl owns packet mirroring rules only.
Everything else is a pre-existing dependency that it may read but must not
create, update, associate, or delete.

The first live preflight found an additional environment prerequisite: the
Network Security API rejected creation of a project-scoped mirroring deployment
group in a billing-enabled standalone project with `project does not belong to
an organization`. Google documents the resource and IAM at project scope but
does not state this organization-membership requirement in the create guide.
The redacted result is in
`test/e2e/results/gcp-control-plane-ownership.md`. A repeat must use an isolated
project already attached to an organization; attaching or moving a project is
outside this experiment's authority.

## Resource identity and ownership table

| Resource | Scope and durable identity | Candidate owner | Mutable fields relevant to coverage | Trawl action |
|---|---|---|---|---|
| Consumer project | numeric project number | cloud administrator | IAM, APIs, billing | verify only |
| Consumer VPC | Compute network self-link plus provider numeric network ID | network administrator | global firewall-policy association, endpoint-group association, subnets | verify only |
| Global network firewall policy | project plus server-generated policy ID | network administrator | associations, firewall rules, mirroring rules, fingerprint | verify policy and effective hierarchy; mutate only an owned mirroring rule if later authorized |
| Mirroring rule | policy ID plus unique integer priority | future `PortMirror` | action, selectors, direction, security profile group, disabled, description | only candidate owned resource |
| Target secure tag | TagValue resource name | IAM/tag administrator | value existence and network binding | verify only |
| Secure-tag binding | TagValue plus target full resource name/binding name | workload administrator | target VM membership | verify only; never bind or unbind |
| Mirroring endpoint-group association | `projects/{number}/locations/global/mirroringEndpointGroupAssociations/{name}` | network/security administrator | VPC network, endpoint group, state | verify only |
| Mirroring endpoint group | `projects/{number}/locations/global/mirroringEndpointGroups/{name}` | security administrator | immutable deployment-group target, labels, state, associations | verify only |
| Custom mirroring security profile | organization or project resource name at `locations/global` | security administrator | endpoint group, allowed deployment groups in broker mode | verify only |
| Security profile group | organization or project resource name at `locations/global`; observe `data_path_id` | security administrator | custom mirroring profile reference | verify only |
| Mirroring deployment group | `projects/{number}/locations/global/mirroringDeploymentGroups/{name}` | producer administrator | producer network, connected endpoint groups | verify only |
| Mirroring deployment | `projects/{number}/locations/{zone}/mirroringDeployments/{name}` | producer administrator | deployment group, forwarding rule, state | verify per source zone only |
| Forwarding rule | producer project, region, and Compute self-link | producer administrator | `isMirroringCollector`, network, backend | verify only |
| Backend service and health check | producer project/region resource URLs | producer administrator | instance groups, health policy | verify only |
| Collector instance group | producer project, zone/region, resource URL | producer administrator | membership, named ports, autoscaling/update policy | verify only |

References:

- [Network Security API v1](https://docs.cloud.google.com/network-security-integration/docs/reference/rest)
- [Compute firewall policy REST resource](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewallPolicies)
- [Mirroring endpoint-group REST resource](https://docs.cloud.google.com/network-security-integration/docs/reference/rest/v1/projects.locations.mirroringEndpointGroups)

## Candidate rule ownership marker

Packet mirroring rules have no provider-enforced labels. Their stable API key is
the policy and priority; `ruleName` and `description` are mutable and not unique.
The experiment uses all of these together:

```text
priority: allocated from an administrator-reserved closed range
ruleName: trawl-<first 12 lowercase hex characters of PortMirror UID>
description: trawl.cloud/portmirror-uid=<full UID>; desired-sha256=<digest>
```

The UID marker is necessary for discovery but never sufficient for deletion.
An owned rule is deletable only when all are true:

1. it is in the configured policy and reserved priority range;
2. its description contains the exact full UID in the defined grammar;
3. its rule name contains the matching UID prefix;
4. its security profile group equals the immutable expected dependency; and
5. the controller observed the same policy fingerprint or completed a fresh
   conflict read immediately before the mutation.

If any check disagrees, ownership is ambiguous and mutation stops. A matching
selector without the marker is foreign. A marker copied onto another priority
is a duplicate/ambiguous resource; Trawl does not choose one silently.

The experiment must determine whether the Compute API offers a request ID or
other idempotency key for add, patch, and remove operations. If it does not,
safe retry relies on read-before-write, exact priority identity, desired digest,
policy fingerprint, and a complete post-error read.

## Priority allocation

The cloud administrator reserves a contiguous priority range exclusively for
Trawl research. Allocation is deterministic from the full Kubernetes UID but
collisions are possible because the priority space is finite:

1. hash the UID into the reserved range;
2. inspect the candidate priority;
3. if occupied by the same UID and desired digest, treat it as the same intent;
4. if occupied by anything else, report contention and perform no probing
   writes or linear search; and
5. require the operator to choose a different explicit allocation before a
   retry.

This deliberately favors a visible conflict over nondeterministic ownership.
The experiment records whether a future API should expose the allocated
priority as immutable desired state rather than deriving it.

## Complete observation

A control-plane observation is authoritative only after all of these reads
succeed:

- caller project identity and enabled API surface;
- consumer VPC numeric identity and its sole global firewall-policy
  association;
- all mirroring rules in that policy plus policy fingerprint;
- effective firewall and mirroring rules for each selected VM/NIC;
- target tag values and effective bindings;
- endpoint-group association, endpoint group, security profile, and security
  profile group, including state/reconciling fields;
- deployment group and a deployment for each selected source zone;
- forwarding rule purpose, project, region, network, and mirroring-collector
  setting;
- backend instance groups and health; and
- legacy VPC Packet Mirroring policies applicable to any selected workload.

Failure or pagination loss returns no authoritative absence. A resource state
such as `ACTIVE` is configuration evidence, not end-to-end packet evidence.

## One-mutation state machine

The candidate reconciler shape remains read-plan-audit-apply-read:

1. Read the complete observation.
2. Reject a missing dependency, stale/reconciling dependency, foreign rule at
   the priority, applicable legacy mirror, ineffective selector, or incomplete
   zone path.
3. Compute at most one add, patch, enable/disable, or remove-rule mutation.
4. Commit the exact intent to Trawl's durable audit ledger.
5. Send one Compute API operation with the observed policy fingerprint where
   supported.
6. Record the provider operation ID and succeeded/failed audit outcome.
7. Requeue and perform a new complete read. Never set `Active` from the
   operation result.

The research experiment performs these steps manually or with an inert
investigation harness. It must not add a production controller path.

## Failure-injection matrix

| Case | Injection | Safe expected behavior | Evidence |
|---|---|---|---|
| F01 | candidate priority already holds a foreign rule | no mutation; external priority conflict | before/after policy fingerprint and byte-identical foreign rule |
| F02 | two writers add different rules at one priority | exactly one succeeds; loser re-reads and reports conflict | both operation IDs and final single rule |
| F03 | response is lost after add request | complete read discovers same UID/digest or ambiguity; no duplicate priority | transport interruption record and final rule inventory |
| F04 | list/get returns stale state after successful operation | remain pending and retry boundedly; never issue a second different create | operation timeline and reads |
| F05 | owned rule fields changed externally | report drift; do not overwrite until fresh desired/audit decision | old/new digest and zero hidden writes |
| F06 | UID marker copied to a second priority | report ambiguous ownership; delete neither automatically | full policy inventory |
| F07 | source `/32` address is reassigned | stop coverage claim and mutation until source identity is re-resolved | old/new VM and NIC numeric IDs |
| F08 | target secure tag rebound | report changed selected workload set; no silent adoption | tag-binding history and effective rules |
| F09 | endpoint group or security profile rewired | dependency drift; do not patch rule to follow it | old/new full resource names |
| F10 | one zonal deployment removed or becomes unhealthy | partial/unverified coverage; existing rule remains unchanged | per-zone reads and packet evidence |
| F11 | read permission revoked before deletion | retain cleanup guard; no absence claim | denied read and surviving rule |
| F12 | write permission revoked before deletion | retain cleanup guard with exact rule identity | successful read, denied delete, later recovery |
| F13 | rule deletion succeeds but response is lost | read until exact priority is absent; do not remove cleanup guard early | operation/read timeline |
| F14 | policy association changes to another policy | stop; do not search and mutate the replacement policy | association before/after |
| F15 | applicable legacy VPC mirror appears | external contention; do not create/enable NSI rule | effective workload configuration |
| F16 | policy fingerprint changes between plan and mutation | conditional request fails or pre-write re-read detects it; replan | fingerprints and zero overwritten rules |

## Cleanup proof

Cleanup is complete only after:

- a full policy read proves no priority or description contains the test UID;
- the provider operation has reached a terminal state;
- the pre-existing policy, firewall rules, endpoint/profile chain, tag
  bindings, deployments, forwarding rule, and instance groups match their
  before-test fingerprints; and
- a second read after the consistency wait reaches the same result.

Deleting the disposable projects is an additional backstop, not a substitute
for proving the candidate ownership algorithm removed only its rule.

## Decision output

T062 writes `test/e2e/results/gcp-control-plane-ownership.md`. GCP remains
blocked if any case can duplicate a rule, overwrite a foreign priority, follow
a rewired dependency, abandon a UID-marked rule, or require broad mutation of
pre-existing resources.

The 2026-09-21 standalone-project attempt did not reach F01. T062 remains open:
the prerequisite failure is evidence about eligibility, not ownership or safe
cleanup behavior inside an eligible organization project.
