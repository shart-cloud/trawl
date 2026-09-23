# GCP Packet Mirroring Coverage Matrix

**Date**: 2026-09-21

**Task**: T053

**Status**: Test design; not yet executed

## Purpose

This matrix defines what NSI direct-mode Packet Mirroring is expected to copy,
what it is documented not to copy, and the evidence needed before Trawl could
make a coverage claim. Expected omissions remain visible results. They are not
removed from a test because the provider documentation predicts them.

Every flow carries a unique trial ID in its payload where the protocol permits
it. Generator, destination, collector, and Cloud Monitoring counts use one
closed time window. Packet captures are bounded and contain only disposable
test traffic.

## Core traffic matrix

| Case | Initiator and firewall result | NSI rule | Documented expectation | Required evidence |
|---|---|---|---|---|
| C01 | external/source VM -> target VM, ingress allowed | `INGRESS/MIRROR` | both directions of the accepted session mirrored | SYN/request and response packet IDs at collector |
| C02 | external/source VM -> target VM, ingress denied | `INGRESS/MIRROR` | denied ingress is not evaluated by mirroring rules and is not mirrored | sender attempt, firewall denial evidence, zero matching collector packets |
| C03 | target VM -> destination VM, egress allowed | `EGRESS/MIRROR` | both directions of the target-initiated session mirrored | request and response IDs at collector |
| C04 | target VM -> destination VM, egress denied | `EGRESS/MIRROR` | mirroring evaluation precedes egress firewall evaluation | attempted packet at collector and denial/no receipt at destination |
| C05 | target VM receives a session, only `EGRESS/MIRROR` exists | egress | session does not match merely because replies leave the target | accepted session at target and zero mirrored trial IDs unless another rule matches |
| C06 | target VM initiates a session, only `INGRESS/MIRROR` exists | ingress | session does not match merely because replies enter the target | completed session and zero mirrored trial IDs unless another rule matches |
| C07 | target VM, both initiator directions tested | separate ingress and egress rules | each session is selected by its initiator direction; packets are not duplicated by both rules | one collector copy per original packet and rule/effective-policy read-back |
| C08 | allowed traffic matches higher-priority `DO_NOT_MIRROR` | lower `MIRROR` | no copy; lower rule not evaluated | effective priorities and zero collector trial IDs |
| C09 | allowed traffic matches higher-level `MIRROR` | lower-level `DO_NOT_MIRROR` | higher-level decision wins | effective hierarchy plus collector receipt |
| C10 | no mirroring rule matches | none | no copy | completed original flow and zero collector trial IDs |

The output must describe direction as **session-initiator direction**. It must
not translate `INGRESS` or `EGRESS` into Trawl's current one-sided packet-copy
meaning.

References:

- [Firewall policies and mirroring rules](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/firewall-policies-overview)
- [NSI out-of-band packet evaluation](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/out-of-band-integration-overview)

## Protocol and address matrix

| Case | Values | Expected result or limit |
|---|---|---|
| C11 | IPv4 TCP, UDP, ICMP | supported; TCP/UDP filters use destination ports only |
| C12 | IPv6 TCP, UDP, ICMPv6 protocol 58 | supported when the whole VPC and collector path are dual-stack |
| C13 | IPv4 and IPv6 in one broad rule | both families copied and distinguishable through the metric `ip_protocol` label |
| C14 | TCP source-port-only selection | unsupported; API must reject rather than broaden |
| C15 | ICMP type/code selection | unsupported; API must reject rather than broaden |
| C16 | IPv6 Hop-by-Hop protocol | unsupported by mirroring rules |
| C17 | near-MTU inner packet | complete inner headers and payload preserved after GENEVE decapsulation |
| C18 | fragmented IPv4 and IPv6 flows | fragments counted and reassembly behavior recorded separately for Suricata and Zeek |

## Source identity and interface matrix

| Case | Setup | Question and required observation |
|---|---|---|
| C19 | target VM has the selected secure tag | prove only effective bindings select it; record tag key/value resource and binding identity |
| C20 | tag removed while the rule remains | prove coverage stops and the rule reports an ineffective target instead of silently selecting all VMs |
| C21 | tag rebound to a replacement VM | prove the replacement becomes selected; record why tag identity is not immutable VM/NIC identity |
| C22 | selected `/32` or `/128` address is released and reused | prove whether a replacement workload inherits coverage; treat inheritance as an identity hazard |
| C23 | VM has NICs in two VPC networks | prove only the NIC in the policy-associated VPC is copied |
| C24 | same VM has applicable configuration in both NIC VPCs | distinguish copies by GENEVE Network ID and Endpoint ID and check for duplication |
| C25 | rule uses generic REST `targetResources`, `targetServiceAccounts`, or mirroring-specific `targetSecureTags` | record which selectors the v1 API accepts for a packet mirroring rule; do not infer support from the generic rule schema |
| C26 | all target secure tags become ineffective | prove the rule is ignored rather than broadened to every instance |

## GKE matrix

| Case | Setup | Expected evidence |
|---|---|---|
| C27 | two Pods on one node, Intranode Visibility disabled | same-node flow is absent from mirror; node and Pod placement saved |
| C28 | two Pods on one node, Intranode Visibility enabled | same-node flow is present; exact cluster setting saved |
| C29 | Pods on different nodes | inter-node flow behavior recorded independently of C27/C28 |
| C30 | Pod to external destination | node NIC and translated/original address visibility recorded |
| C31 | external source to Pod | ingress firewall order and address seen by collector recorded |
| C32 | Pod rescheduled during the window | endpoint cookie, node, tag target, and coverage transition recorded; the window is not claimed continuous without proof |

Reference: [GCP Packet Mirroring overview](https://docs.cloud.google.com/vpc/docs/packet-mirroring)

## Zonal producer matrix

| Case | Setup | Required result |
|---|---|---|
| C33 | source and healthy deployment in same zone | packets received in that zone and no cross-zone assumption |
| C34 | source zone has no deployment; supported cross-zone path exists | actual selected backend zone, transfer behavior, latency, and cost dimension recorded |
| C35 | source zone has no usable deployment | provider metric and collector absence recorded; global resources must not imply coverage |
| C36 | deployment exists but all instance-group backends unhealthy | packet/provider drop evidence and recovery time recorded |
| C37 | one of two source zones loses its deployment | status conclusion is partial, never globally `Active` |
| C38 | collector restarts during a flow | lost and duplicate packets bounded using packet IDs |

## Legacy interoperability matrix

Run these cases only in the disposable consumer project and remove NSI fully
before establishing each legacy control.

| Case | Setup | Documented expectation |
|---|---|---|
| C39 | legacy policy only mirrors HTTP and ICMP | both filters behave according to legacy policy |
| C40 | add NSI rule mirroring HTTP only to the same workload | NSI takes precedence; legacy ICMP coverage terminates |
| C41 | disable but do not delete the NSI rule | measure whether legacy resumes; do not infer from resource presence |
| C42 | remove all applicable NSI configuration | verify legacy resumes before cleanup conclusion |

Any applicable legacy policy is external contention for a future Trawl
provider. Trawl must not create NSI configuration that suppresses it.

## Result vocabulary

Each cell records one of:

- `Observed`: all named packet and control-plane evidence agrees;
- `ObservedBlindSpot`: original traffic is proved but the documented omission
  is also proved;
- `ProviderDrop`: a provider drop metric accounts for the missing copy;
- `CollectorDrop`: the outer packet arrived but the collector did not produce
  the expected inner packet;
- `Unattributable`: aggregate evidence exists but cannot be tied to the cell;
- `Unmeasured`: a required observation is missing; or
- `ContradictsDocumentation`: measured behavior differs from the cited
  provider contract and requires a dated follow-up.

No result uses `Pass` merely because an expected blind spot occurred.

## Evidence artifact

T060 writes `test/e2e/results/gcp-packet-mirroring-coverage.md` with the full
matrix, selected and omitted cells, resource read-back, trial time windows,
packet counts at all four observation points, and cleanup verification.
