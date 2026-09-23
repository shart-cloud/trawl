# Research: AWS Cloud Fabric

**Feature**: `003-cloud-fabric`

**Date**: 2026-09-20

## Decision 1: Ship AWS alone

The first slice supports AWS VPC Traffic Mirroring. GCP is not scaffolded in
the API or provider layer. Both documented GCP alternatives currently admit a
source-side performance effect, which conflicts with Constitution Principle I.
Azure Virtual Network TAP remains excluded for the same constitutional reason.

The GCP alternatives, their native resource path, and the limitations that
prevent an implementation are recorded separately in
[`gcp-research.md`](gcp-research.md).

This is a scope decision, not a permanent provider ranking. A later provider
gets its own specification after it demonstrates that the observed workload's
traffic is not modified, blocked, delayed, or redirected, or after the
constitution's documented exception or amendment process is completed.

## Decision 2: Extend `PortMirror`, not `NetworkTap`

Cloud mirroring uses the existing `PortMirror` resource. `NetworkTap` still
describes only the receiving observation point and never mutates an external
fabric. There is no API reference between the two resources.

The AWS variant keeps the existing top-level `sources`, `target`, and
`direction` intent and adds an `aws` scope containing the expected account and
region. `deviceRef` becomes provider-conditional: required for
`MikroTikRouterOS7`, forbidden for `AWSVPC`. This preserves existing manifests
and keeps the common intent readable without inventing an abstract multi-cloud
object before a second compliant cloud exists.

Alternatives rejected:

- A new `CloudTap` kind would duplicate authorization, finalization, audit, and
  status semantics already owned by `PortMirror`.
- Adding cloud fields to `NetworkTap` would couple the receiving sensor's truth
  to an independent provider mutation and failure domain.
- A generic provider-configuration map would evade structural schema and CEL
  validation at the security boundary.

## Decision 3: Exact resources and an immutable AWS scope

An AWS declaration names:

- one expected 12-digit account ID;
- one AWS region;
- one or more exact `eni-*` source IDs;
- one pre-existing exact `tmt-*` Traffic Mirror target ID; and
- `Both`, `Ingress`, or `Egress`.

Provider, account, region, and target are immutable. Sources and direction may
change. The immutable fields are the cleanup boundary; changing them in place
could make finalization look in a different account, region, or target from the
one where resources remain billable.

The controller calls STS `GetCallerIdentity` and refuses to mutate when the
returned account differs from the declared account. The account field is not a
credential selector: it is a guard against a misbound workload identity.

Dynamic source selection, cross-account targets, cross-region sessions,
packet truncation, user filters, and explicit session priorities are separate
features.

## Decision 4: Workload identity is the only credential path

The manager uses AWS SDK for Go v2's default credential chain, intended for a
platform-issued pod identity such as EKS Pod Identity or an IRSA projected
service-account token. No `PortMirror` field or Kubernetes Secret accepts AWS
access keys.

The deployed ServiceAccount gains only the workload-identity annotation or
association required by the installation. The repository supplies an example
IAM policy, not credentials or an account-specific role ARN.

## Decision 5: Trawl owns filters, rules, and sessions; never the target

One `PortMirror` owns one Traffic Mirror filter, up to four accept-all rules,
and one Traffic Mirror session per source ENI. The rule set is the Cartesian
product of requested direction and IP family:

| Direction | IPv4 rule | IPv6 rule |
|---|---:|---:|
| Ingress | ingress accept | ingress accept |
| Egress | egress accept | egress accept |
| Both | both directions | both directions |

AWS mirrors no traffic from a filter without rules, so a filter alone can
never satisfy `Active`. Rules use `0.0.0.0/0` or `::/0` as both source and
destination, `accept`, and no protocol or port restriction. Session packet
length is omitted so Trawl does not intentionally truncate packets.

The source ENIs and Traffic Mirror target are dependencies. Trawl describes
them but never creates, tags, modifies, or deletes them.

References:

- [AWS filter concepts](https://docs.aws.amazon.com/vpc/latest/mirroring/traffic-mirroring-filters.html)
- [CreateTrafficMirrorSession API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateTrafficMirrorSession.html)
- [CreateTrafficMirrorFilterRule API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateTrafficMirrorFilterRule.html)

## Decision 6: UID tags and idempotency tokens are both required

Every owned filter, rule, and session carries:

- `trawl.cloud/managed-by=trawl`;
- `trawl.cloud/portmirror-uid=<Kubernetes UID>`;
- `trawl.cloud/portmirror-namespace=<namespace>`; and
- `trawl.cloud/portmirror-name=<name>`.

The UID is authoritative. Names are diagnostic only and never used to adopt a
resource. Deterministic AWS client tokens are derived from the PortMirror UID
and the logical resource key. Tokens make a lost create response safe to retry;
tags make the resulting resource discoverable after the token's idempotency
window or a controller restart.

The controller never adopts an untagged resource or a resource carrying
another UID, even when its fields happen to match.

## Decision 7: One mutation per reconciliation step

AWS realization is a read-plan-audit-apply-read state machine. Each reconcile:

1. describes dependencies and all owned resources;
2. computes the next single provider mutation needed;
3. durably records that exact logical mutation;
4. performs one AWS write call;
5. records its succeeded or failed outcome; and
6. requeues for provider read-back.

`Active` is reached only on a later observation that matches the whole desired
graph. A successful write response is never used as proof. This shape gives
each AWS API attempt a distinct audit pair and makes partial creation, lost
responses, throttling, and eventual consistency ordinary states rather than
special rollback paths.

Deletion uses the same ladder in reverse dependency order: sessions, rules,
then filter. The finalizer is removed only after a read finds no resource with
the PortMirror UID. The pre-existing target and ENIs are never cleanup targets.

## Decision 8: Existing sessions are external contention

AWS permits multiple sessions per source ENI, evaluates them by ascending
session number, and mirrors each packet only once. An all-traffic Trawl session
could therefore starve a lower-priority external session, while a higher-
priority external session could make Trawl's coverage incomplete.

If any source has a session not owned by this PortMirror, the provider reports
external contention and performs no mutation. When no session exists, Trawl
uses session number `1`. Trawl never reprioritizes or deletes an external
session.

This provider-side check complements the Kubernetes-side older-claim-wins rule.
The latter prevents two Trawl resources from racing; the former respects state
created outside Trawl.

Reference: [AWS session concepts](https://docs.aws.amazon.com/vpc/latest/mirroring/traffic-mirroring-sessions.html).

## Decision 9: Usage is session-hours first; byte metrics require proof

AWS charges Traffic Mirroring by active session-hour. Status therefore reports
the provider-observed active session count and the `ActiveSessionHour` billing
basis, but never converts it to currency.

CloudWatch exposes mirrored and skipped bytes under the EC2 `InstanceId`
dimension, aggregated across an instance's network interfaces. Those values
are not automatically attributable to one PortMirror. Byte fields remain nil
unless the controller proves that all mirrored interfaces contributing to the
instance metric are owned by this declaration for the complete measurement
window. Measured zero is represented by a non-nil zero; unavailable, delayed,
or aggregate-only data stays nil with an explanatory condition.

Reference: [AWS Traffic Mirroring CloudWatch metrics](https://docs.aws.amazon.com/vpc/latest/mirroring/traffic-mirror-cloudwatch.html).

## Decision 10: Add structured external-resource audit fields

The audit record gains an optional `providerResources` list containing provider,
account, region, resource kind, logical key, and provider ID when known. These
are structured ledger fields, not Loki labels. Existing `portmirror.configure`
and `portmirror.revert` action values remain unchanged, so the low-cardinality
telemetry contract does not expand.

Each logical AWS mutation has a stable key derived from action, PortMirror UID,
generation, logical resource key, and desired fingerprint. Replaying the same
attempt commits byte-identical intent; a different attempt cannot collide with
it merely because the Kubernetes generation is unchanged.

## Decision 11: Use AWS SDK for Go v2 behind narrow clients

`internal/fabric/aws` depends on small local EC2, STS, and CloudWatch client
interfaces containing only the operations it calls. Production adapters use
AWS SDK for Go v2; unit tests use deterministic fakes. Provider decision logic
stays free of Kubernetes clients.

No generic cloud registry is introduced in this slice. The manager explicitly
constructs the AWS provider beside the existing MikroTik registry, and the
PortMirror controller selects the typed path from the validated provider enum.
This is the smallest design with a current consumer and does not pretend GCP's
resource model is already understood.

## Decision 12: Acceptance is opt-in and fails loudly once selected

The AWS acceptance suite is build-tagged consistently with the existing e2e
suites and requires an explicit AWS opt-in environment variable. Not opting in
is not a test selection. Once selected, missing identity, account, region,
source ENIs, target, collector reachability, or permissions fails with a remedy;
none of those conditions becomes `t.Skip`.

The acceptance evidence covers create, packet receipt, stable no-op reconcile,
out-of-band drift, partial/lost response recovery, audit outage, external
session contention, and deletion with zero UID-tagged leftovers.

## IAM findings

AWS exposes resource-level controls and tag conditions for Traffic Mirror
filters, rules, and sessions. The example policy uses request tags for creates
and resource tags for modify/delete operations, scopes region and account, and
grants read-only describe calls for exact dependency verification. It does not
grant creation or deletion of targets, network interfaces, instances, load
balancers, routes, or security groups.

Reference: [EC2 actions, resources, and condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html).
