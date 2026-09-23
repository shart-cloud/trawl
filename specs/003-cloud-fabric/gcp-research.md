# Research: GCP Packet Mirroring

**Feature**: `003-cloud-fabric`

**Date**: 2026-09-21

**Status**: Research only; no GCP API, controller, or deployment work is
authorized by this document

The bounded evidence backlog for these findings is in
[`gcp-tasks.md`](gcp-tasks.md).

## Conclusion

The GCP-native path for a new deployment is **Network Security Integration
(NSI) out-of-band Packet Mirroring in direct mode**. Google recommends NSI for
new deployments instead of legacy VPC Packet Mirroring. It provides the better
control-plane model, full packet copies in GENEVE, global firewall-policy
mirroring rules, cross-project producer and consumer separation, and
per-instance mirrored and dropped packet metrics.

It is not currently eligible for implementation in Trawl. Google documents
that matching packets cause Compute Engine to process both the original and
mirrored packets at a slower rate, and advises against mirroring third-
generation machine families and later because the slower route cancels their
high-bandwidth networking benefit. That is a direct conflict with Constitution
Principle I, which says monitoring MUST NOT modify, block, delay, or redirect
observed traffic. Calling the integration "out-of-band" does not remove its
documented source-side effect.

Legacy VPC Packet Mirroring does not avoid the conflict. It mirrors on the VM,
consumes additional VM bandwidth, and documents the same slower packet-
processing behavior. Broker mode does not solve it either and is currently a
Preview feature.

The result is a researched design and an explicit implementation gate, not a
provider stub. GCP types, credentials, permissions, dependencies, and condition
reasons should remain absent until the gate at the end of this document is
satisfied.

## Official-source review: 2026-09-21

T050 rechecked the claims in this document against current Google Cloud product,
REST, IAM, monitoring, quota, and pricing documentation. No source removed the
passive-traffic blocker. The review established these current facts:

| Area | Dated finding | Consequence |
|---|---|---|
| Recommended product | Google still recommends NSI Packet Mirroring for new deployments instead of legacy VPC Packet Mirroring | Direct-mode NSI remains the design target |
| Launch stage | Direct mode is the default and is not marked Preview; broker mode and broker endpoints are explicitly Preview | Broker mode remains outside a first implementation and performance run |
| Source effect | NSI still documents slower original-and-mirrored packet processing and advises against third-generation machine families and later | Constitution Principle I remains failed before measurement |
| API surface | Mirroring deployment groups, deployments, endpoint groups, and endpoint-group associations are present under Network Security API `v1`; mirroring rules use Compute API `v1` | A future client would need both APIs; no SDK is added by this research |
| Rule mutation | Google documents `compute.firewallPolicies.update` for packet mirroring rule changes | The permission covers a shared policy and remains a least-privilege concern |
| Selector surface | The generic Compute `packetMirroringRule` schema exposes target resources, service accounts, and secure tags, while the mirroring-specific stable CLI reference foregrounds target secure tags and Google separately says source secure tags are unsupported | Coverage case C25 must prove what the live v1 API accepts; the repository does not infer exact-source support from a generic schema |
| Shared associations | One global network firewall policy and at most one mirroring endpoint-group association can apply to a VPC | Trawl cannot install an isolated parallel policy stack |
| Producer limits | A deployment is zonal, one deployment per zone per group; default quotas include five mirroring deployments per zone/project and twenty deployment groups per project | Quota and every selected source zone are experiment prerequisites |
| Project eligibility | A live create in a billing-enabled standalone project failed with `project does not belong to an organization`, although the create guide describes a project-scoped resource without stating this prerequisite | Real-GCP experiments require an isolated project already belonging to an organization; evidence is recorded in `test/e2e/results/gcp-control-plane-ownership.md` |
| Consumer limits | Published defaults include forty custom mirroring profiles and forty profile groups per project; rule attributes share the firewall-policy quota | A rule can fail from shared policy complexity even when rule count looks available |
| Metrics | Mirrored packets, mirrored bytes, and dropped packets are GA `gce_instance` DELTA metrics sampled every 60 seconds; samples can be invisible for up to 240 seconds and the NSI guide states six-week retention | Query windows wait four minutes and preserve unavailable versus zero |
| GENEVE | Direct mode carries Network ID, 128-bit opaque Endpoint ID, and 64-bit Profile ID options in Google option class `0x0132` | Collector evidence retains opaque identities instead of inventing VM mappings |
| Identity | GKE federation and projected-token federation for self-managed Kubernetes remain keyless paths; ordinary GKE host-network pods bypass the GKE workload identity metadata path | Only the non-host-network controller manager may hold the control-plane identity |
| Pricing basis | NSI billing still has consumer data processing per GiB and producer usage per deployment-hour | Trawl may state units, never catalog prices or estimated currency |

Two documentation ambiguities became explicit research work rather than hidden
assumptions:

1. T060/C25 records which target selector fields the live Compute v1 packet-
   mirroring-rule endpoint actually accepts.
2. T063 records the exact permissions returned by the live methods and whether
   `compute.firewallPolicies.update` can be acceptably conditioned to the named
   policy. Google documentation uses both broad Network Security role tables
   and task-specific role names; neither is copied wholesale into runtime IAM.

Sources reviewed:

- [NSI out-of-band integration overview](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/out-of-band-integration-overview)
- [Network Security API REST reference](https://docs.cloud.google.com/network-security-integration/docs/reference/rest)
- [NSI quotas and limits](https://docs.cloud.google.com/network-security-integration/docs/quotas)
- [Compute packet mirroring rule schema](https://docs.cloud.google.com/compute/docs/reference/rest/v1/networkFirewallPolicies/getPacketMirroringRule)
- [Compute Engine packet-mirroring metrics](https://docs.cloud.google.com/monitoring/api/metrics_gcp_c)
- [Network Security IAM permissions](https://docs.cloud.google.com/iam/docs/roles-permissions/networksecurity)
- [Workload Identity Federation with Kubernetes](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-kubernetes)
- [Network Security Integration pricing](https://cloud.google.com/products/network-security-integration/pricing)

## The GCP-native packet path

NSI separates the network whose traffic is copied (the **consumer**) from the
network running the collectors (the **producer**).

```text
consumer VM NIC
  -> global network firewall policy mirroring rule
  -> security profile group
  -> CUSTOM_MIRRORING security profile
  -> mirroring endpoint group + VPC association
  -> zonal mirroring deployment group/deployment
  -> internal passthrough Network Load Balancer
  -> instance-group collector backend
  -> GENEVE/UDP 6081 packet consumed by Trawl-compatible collector
```

The rule alone is not proof of coverage. The endpoint-group association,
profile chain, same-zone or cross-zone deployment, load balancer, healthy
instance-group backend, producer firewall access, GENEVE decapsulation, and
analyzer receipt must all work. A truthful `Active` claim would require
observation across that whole path, including an end-to-end test packet; API
read-back of a mirroring rule is insufficient.

Direct mode is the only candidate for a first implementation. Broker mode can
replicate traffic to multiple producers, but its endpoints and related
behavior are Preview and add another zonal hop whose existence is not proof
that a deployment received the traffic.

Official references:

- [NSI out-of-band integration overview](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/out-of-band-integration-overview)
- [Configure mirroring deployments](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/configure-deployments)
- [Configure custom security profiles](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/configure-custom-security-profiles)
- [Create and manage mirroring rules](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/create-manage-mirroring-rules)

## How it could fit Trawl if the passive-traffic gate changes

The narrowest plausible ownership model is:

1. A cloud administrator pre-provisions the producer deployment group,
   zonal deployments, internal passthrough load balancer, instance-group
   collectors, mirroring endpoint group and association, custom security
   profile, and security profile group.
2. The administrator also supplies the existing global network firewall policy
   already associated with the consumer VPC. Trawl cannot attach a private
   policy of its own because a VPC can have only one associated global network
   firewall policy.
3. One `PortMirror` owns only one or more mirroring rules in a reserved priority
   range of that policy. Its UID is written into each rule description because
   rules are identified by their policy and unique priority rather than by a
   taggable resource identity.
4. The controller reads the effective rule hierarchy and all pre-provisioned
   dependencies, durably audits one mutation, changes one rule, and then reads
   the complete path back. It never creates, associates, changes, or deletes
   the shared policy, endpoint/profile chain, network, collector, or load
   balancer.
5. Deletion retains the finalizer until the UID-marked rules are absent. It
   must never infer ownership from matching selectors or a priority alone.

This is only a candidate design. It has a weaker ownership boundary than AWS:
the global policy is shared with unrelated firewall administration, rule
priorities are a policy-wide namespace, and rule descriptions are diagnostic
metadata rather than provider-enforced ownership tags. Before implementation,
a prototype would have to prove safe create retry, discovery after a lost
response, conflict handling, update, and cleanup against the real APIs.

The controller would use Application Default Credentials with short-lived
workload identity. On GKE that means Workload Identity Federation for GKE; on
Talos or another self-managed Kubernetes cluster it means IAM Workload Identity
Federation using a projected Kubernetes ServiceAccount token. A service-account
key file in a `PortMirror`, Secret, or image is not an acceptable credential
path.

References:

- [Global network firewall policies](https://docs.cloud.google.com/firewall/docs/network-firewall-policies)
- [`mirroring-rules create` reference](https://docs.cloud.google.com/sdk/gcloud/reference/compute/network-firewall-policies/mirroring-rules/create)
- [Workload Identity Federation with Kubernetes](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-kubernetes)
- [Workload Identity Federation for GKE](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity)

## Limitations that must remain visible

### 1. Mirroring can slow the observed workload

For matching packets, Compute Engine processes the original and mirrored copies
at a slower rate. The effect depends on machine type, packet size, and CPU
utilization. Google specifically does not recommend mirroring on third-
generation machine families and later. This is not merely collector overhead;
it is a documented change to the source packet-processing path and therefore
fails Trawl's current passive-traffic rule.

Legacy VPC Packet Mirroring is no safer for this requirement: mirroring happens
on the VM and consumes its bandwidth. Filters can reduce the effect but would
also narrow detection coverage, so they are not a constitutional remedy.

### 2. NSI cannot select an exact NIC by immutable provider ID

NSI rules select workloads with target secure tags and select sessions with
source or destination CIDRs, protocols, destination ports, and an ingress or
egress initiator direction. They do not take an exact Compute Engine network-
interface resource ID. Source secure tags are not supported.

An IP address can move or be reused, while a secure-tag binding is separately
mutable. Neither has the same identity and contention properties as the exact
AWS ENI IDs in this feature. A future specification must define what resource
is pinned, how tag bindings and IP reuse are observed, and how two declarations
reach the same winner without Trawl silently expanding its scope.

For multi-NIC VMs, only the interface in the VPC where the policy applies is
mirrored. Other interfaces need their own applicable configuration, so VM
identity alone is not enough to state coverage.

### 3. Direction is session initiation, not one-sided packet copying

NSI mirroring rules are session based. `INGRESS` and `EGRESS` choose the
direction in which the session was initiated; after a session matches, packets
in both directions are mirrored. This does not preserve the current
`PortMirror` meanings of copying only ingress packets, only egress packets, or
both.

GCP support therefore cannot reuse the existing `direction` field while
pretending the observation is equivalent. It needs either a provider-specific
session-direction contract or a deliberately narrower API with the mismatch
made explicit in desired and observed state.

### 4. Firewall order creates known blind spots

Ingress packets denied by firewall rules are dropped before NSI mirroring rules
are evaluated, so attempted denied ingress is absent from the mirror. Egress
mirroring is evaluated before egress firewall enforcement. Coverage is
therefore asymmetric and cannot be described simply as "all packets on the
interface."

Rules exist only in global network firewall policies. Priorities are unique
within a policy, a matching rule prevents lower-priority mirroring rules from
being evaluated, and higher levels of the firewall hierarchy can determine
whether lower-level evaluation is reached. `DO_NOT_MIRROR` and `GOTO_NEXT`
rules owned by somebody else can materially change coverage.

The rule language also has protocol-specific gaps: it does not match source
ports, ICMP types or codes, or IPv6 hop-by-hop protocols. A future API must not
offer those filters and then silently broaden them at the provider boundary.

`Active` would require reading effective policy, not only the rule Trawl wrote.
Even then, firewall-policy eventual consistency means a current API shape is
not immediate evidence of packet delivery.

### 5. The control-plane resources are shared and scarce

A VPC can have at most one global network firewall policy association and at
most one mirroring endpoint-group association. Trawl cannot create a dedicated
parallel association without displacing existing network policy or mirroring.
Editing the existing policy means sharing a priority namespace and blast radius
with enforcement rules administered outside Trawl.

The endpoint group and security profiles can be project- or organization-level
resources and the producer may be in another project or organization. A
controller identity broad enough to create or rewire that chain would exceed
the narrow rule lifecycle Trawl needs. The chain should therefore remain an
explicitly verified, pre-existing dependency.

### 6. NSI overrides legacy mirroring rather than composing with it

At the workload level, NSI takes precedence over legacy VPC Packet Mirroring.
When NSI applies, the data plane disregards the workload's legacy policies,
including legacy coverage for traffic not selected by the new NSI rules.
Adding a seemingly narrow NSI rule can therefore terminate an existing mirror.

A future reconciler must treat any applicable legacy configuration as external
contention and perform no mutation. Merely detecting another NSI rule in the
same global policy is also insufficient; the effective workload configuration
and hierarchy must be checked.

### 7. The collector is not today's `NetworkTap`

NSI sends GENEVE-encapsulated traffic over UDP port 6081 to an internal
passthrough Network Load Balancer whose backends must be instance groups;
network endpoint group backends are unsupported. Trawl currently renders
Kubernetes analyzers against a host interface. It has no GCP producer appliance,
GENEVE decapsulation boundary, or contract proving that an inner packet reached
Suricata and Zeek exactly once.

Pointing the load balancer at cluster nodes would not by itself select a pod or
establish correct decapsulation, duplicate handling, health checking, or zone
affinity. The collector path needs its own design and acceptance evidence. Trawl
must not report a mirror `Active` merely because the load balancer says a node
is healthy.

Producer and consumer must not use the same VPC because that creates a
mirroring loop. Each load-balancer forwarding rule can serve only one mirroring
deployment, and the deployment must be in the load balancer's project and in a
zone within its region.

### 8. Zonal coverage can fail partially

Google recommends a producer deployment in every source zone for reliability
and to avoid cross-zone transfer. Cross-zone mirroring is supported but may add
cost and a larger failure domain. In broker mode, an endpoint can exist in a
zone without the corresponding deployment; Google can mirror packets as far as
that endpoint without sending them to a collector.

Status therefore needs per-zone dependency and receipt evidence. A global
endpoint group or a healthy deployment in one zone cannot support an `Active`
claim for sources in every zone.

### 9. GKE has an additional intra-node blind spot

Traffic between Pods on the same GKE node is mirrored only when GKE Intranode
Visibility is enabled. Enabling that cluster-wide behavior is outside a
`PortMirror`'s ownership and may itself have operational consequences. A future
provider must report the prerequisite and refuse a claim of complete pod
coverage when it cannot verify it.

### 10. Metrics are useful but delayed evidence

Cloud Monitoring exposes `/mirroring/mirrored_packets_count`,
`/mirroring/mirrored_bytes_count`, and `/mirroring/dropped_packets_count` per
VM. The samples are produced in one-minute batches, can remain invisible for up
to four minutes, and are retained for six weeks. They can show that the service
processed traffic and loss, but a missing or delayed sample is not zero and the
VM dimension does not prove which `PortMirror` rule caused a packet to be
copied.

Status could expose provider-observed counts only with their resource scope,
measurement interval, and observation time. It must keep nil for an unavailable
or insufficiently attributable value. Collector-side counters remain necessary
because provider-side mirrored bytes do not prove successful GENEVE delivery,
decapsulation, or analysis.

Reference: [Monitor out-of-band integration](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/monitor-out-of-band-integration)

### 11. Cost has several independent dimensions

NSI pricing has consumer data-processing charges for mirrored traffic and
producer charges for deployed mirroring infrastructure. Cross-zone transfer,
load balancer, collector VM, storage, and analysis costs can also apply. Legacy
VPC Packet Mirroring has its own data-processing and transfer basis.

Trawl can report provider-observed usage units and deployment state, never a
currency estimate. Current prices, discounts, credits, free tiers, and contract
terms belong in the provider billing system rather than a Kubernetes status
field.

References:

- [Network Security Integration pricing](https://cloud.google.com/products/network-security-integration/pricing)
- [VPC network pricing](https://cloud.google.com/vpc/network-pricing)

### 12. A standalone project failed the NSI producer prerequisite

On 2026-09-21, a billing-enabled disposable project successfully enabled the
Compute Engine, Network Security, and Cloud Monitoring APIs and created empty
producer and consumer VPCs. The stable Network Security API then rejected the
first project-scoped mirroring deployment group with `project does not belong
to an organization`.

Google's deployment-group overview calls this a global project-level resource,
and the create guide lists project IAM and API enablement but does not state
that the project must belong to an organization. The live result therefore
adds a prerequisite that cannot be inferred from the current create guide. It
does not prove that organization membership alone is sufficient, and Trawl
must not turn the error into an automatic organization or project mutation.

The run created no deployment, load balancer, VM, collector, or mirrored
traffic. Its cleanup and redacted evidence are in
`test/e2e/results/gcp-control-plane-ownership.md`.

References:

- [Create and manage mirroring deployment groups](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/configure-deployment-groups)
- [Mirroring deployment groups overview](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/deployment-groups-overview)

### 13. Legacy VPC Packet Mirroring is a compatibility path, not the default

Legacy VPC Packet Mirroring has a simpler policy resource and can select
instances, subnetworks, or network tags. Unlike NSI, its direction filter is a
packet direction and the collector receives an unencapsulated copy through an
internal passthrough load balancer. Those properties can look closer to the
current `PortMirror` contract.

It remains the wrong default for new work because Google recommends NSI for new
deployments, it consumes source VM bandwidth, it is constrained to sources in
one project, VPC, and region with a same-region collector, and it loses to NSI
when both apply. Supporting it would create a second GCP control plane without
solving the constitutional blocker.

Reference: [VPC Packet Mirroring overview](https://docs.cloud.google.com/vpc/docs/packet-mirroring)

## Implementation gate

GCP implementation may be specified only after one of these becomes true:

- Google documents and Trawl measures a mode in which mirroring does not
  modify, block, delay, redirect, or reduce the packet-processing performance
  of observed traffic; or
- the constitution is amended, or a time-bounded exception is approved, with
  the required scope, rationale, compensating controls, owner, expiry, rollback
  plan, and reference-load performance limits.

Passing that gate is necessary but not sufficient. The follow-on specification
must also prove:

- safe ownership and cleanup inside a shared global firewall policy;
- an identity model stronger than a reusable IP address;
- explicit session-direction semantics instead of reusing packet direction;
- external-contention checks for NSI, legacy mirroring, rule priority, and
  endpoint-group association;
- per-zone producer health and end-to-end packet receipt;
- a supported GENEVE collector architecture for Trawl analyzers;
- no static service-account keys and least-privilege cross-project IAM;
- truthful delayed/unattributable metric handling; and
- real-GCP create, traffic, loss, drift, audit-outage, and cleanup tests that
  fail rather than skip once selected.

The test environment must also be an isolated, billing-enabled project already
belonging to a Google Cloud organization. Organization attachment is a human
bootstrap prerequisite, not something a Trawl controller may create or change.

Until then, the accurate roadmap state is **researched and blocked**, not
planned or partially implemented.
