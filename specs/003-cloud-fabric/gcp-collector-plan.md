# GCP GENEVE Collector Plan

**Date**: 2026-09-21

**Task**: T056

**Status**: Collector proof design; not yet executed

## Question

Can a GCP-supported collector receive NSI direct-mode GENEVE packets, preserve
their source metadata and inner bytes, and deliver each inner packet to
Suricata and Zeek exactly once with measurable loss?

The existing `NetworkTap` workload is not that collector. It reads a host
interface inside Kubernetes. NSI requires an internal passthrough Network Load
Balancer with instance-group backends and sends GENEVE/UDP 6081 to an appliance
that decapsulates the original packet. A healthy load-balancer backend proves
only that its health check succeeded.

References:

- [Understand GENEVE format](https://docs.cloud.google.com/network-security-integration/docs/understand-geneve)
- [Set up producer services](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/configure-producer-service)
- [Mirroring deployments overview](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/deployments-overview)

## Evidence topology

Use dedicated collector VMs in a managed or unmanaged instance group. Do not
place ordinary GKE nodes or the current Trawl manager behind the load balancer.

```text
NSI mirroring deployment
  -> regional internal passthrough Network Load Balancer
  -> zonal instance group
  -> collector VM NIC, UDP 6081
  -> bounded GENEVE decoder
  -> metadata + exact inner frame
       ├─> bounded PCAP evidence writer
       ├─> Suricata input interface/pipe
       └─> Zeek input interface/pipe
```

The first experiment may use a minimal audited decoder and bounded PCAP writer
instead of integrating live analyzers. Analyzer integration is a separate
stage in the same evidence run and uses the identical saved inner-packet corpus
to distinguish decode loss from analyzer loss.

The collector receives no Kubernetes API token and no cloud mutation identity.
It needs only data-plane ingress, health-check ingress, local bounded storage,
and an evidence export path approved for disposable test packets.

## GENEVE contract to preserve

Direct mode supplies the original packet plus Google option class `0x0132`:

| Option | Type | Size | Required handling |
|---|---:|---:|---|
| Network ID | provider-defined option | documented width | retain as opaque VPC correlation value |
| Endpoint ID / endpoint cookie | `0x02` | 128 bits | retain as opaque capture-point identity; never invent a VM mapping |
| Profile ID | `0x03` | 64 bits | retain and compare with security profile-group `data_path_id` |

Unknown options and reserved bits are preserved in raw bounded evidence and
ignored safely by the decoder. Malformed version, option length, protocol type,
or total length increments a closed error counter and cannot crash or block the
receiver. Outer source addresses are diagnostic transport fields, not workload
identity.

Broker-only Timestamp and Network Stable ID options are outside the direct-mode
proof. Seeing them makes the run's assumed mode wrong and invalidates the
result rather than being silently ignored.

## Packet fidelity method

The generator creates deterministic packets spanning:

- IPv4 and IPv6;
- TCP, UDP, ICMP/ICMPv6, and one non-TCP/UDP protocol supported by the rule;
- minimum frames, 256, 512, 1,024, and near-MTU payloads;
- VLAN-free packets expected from the virtual NIC;
- IPv4 fragments and IPv6 fragments; and
- bidirectional flows with monotonic sequence IDs and a payload digest.

At the sender or receiver boundary, record a canonical tuple containing the
inner IP header and transport/payload bytes that the provider promises to copy.
At the collector, decapsulate and compute the same digest. Link-layer fields
that the source capture point does not promise are compared separately and do
not conceal an IP/payload mismatch.

For every case report:

```text
sent by generator
received by original destination
outer GENEVE received
GENEVE decoded
unique inner digest
duplicate inner digest
Suricata accepted/dropped
Zeek accepted/dropped
provider mirrored/dropped metric (delayed diagnostic)
```

## Duplicate and ordering rules

- A packet ID seen more than once with the same endpoint cookie and profile ID
  is a duplicate.
- The same inner packet from different endpoint cookies remains two distinct
  observations until topology proves it is unintended duplication.
- Load-balancer redistribution after a backend change must not cause two
  collectors to accept the same outer packet unnoticed.
- Reordering is measured but not treated as loss. The analyzer bridge must not
  reorder beyond what arrived unless it reports the change.
- Counters are monotonic within one process epoch and carry an epoch ID across
  restarts; a reset never becomes zero traffic.

## Health and readiness

Use a health-check endpoint separate from UDP 6081. It reports ready only when:

- the decoder is accepting packets;
- its bounded queue has capacity;
- the output sink or analyzer bridge is writable; and
- the counter exporter is healthy.

Even this readiness is not packet coverage. `PortMirror Active` would require a
recent canary or natural-traffic receipt tied to every selected source zone and
profile, plus a complete control-plane observation.

## Overload and failure matrix

| Case | Injection | Required behavior |
|---|---|---|
| G01 | input exceeds decode capacity | bounded queue; explicit outer/inner drop counters; no host failure |
| G02 | PCAP storage limit reached | stop evidence write visibly; continue or stop decode according to predeclared mode; never overwrite silently |
| G03 | Suricata backpressure | Suricata loss separated from GENEVE decode and Zeek loss |
| G04 | Zeek backpressure | Zeek loss separated from GENEVE decode and Suricata loss |
| G05 | collector process restart | new counter epoch; health fails during restart; loss window measured |
| G06 | backend VM unhealthy | load balancer removes it; packet loss and redistribution measured |
| G07 | all backends unhealthy | no `Active` claim; provider and source effects measured |
| G08 | same-zone deployment absent | cross-zone choice or absence recorded per source zone |
| G09 | malformed GENEVE options | packet rejected with bounded reason; decoder remains available |
| G10 | producer firewall blocks UDP 6081 | health/data distinction and zero collector receipt visible |
| G11 | overlapping consumer CIDRs | Network ID keeps observations distinct; IP tuple alone is not identity |
| G12 | backend membership changes | no unmeasured duplicate or loss interval |

## Kubernetes integration decision

The evidence run evaluates, but does not implement, these options:

1. **Dedicated GCE collector appliance**: supported directly by the required
   instance-group backend and easiest to reason about, but outside Trawl's
   Kubernetes-only operational model.
2. **Dedicated GKE collector node pool**: might expose nodes through an
   instance group, but load-balancer delivery selects a node rather than a pod;
   upgrades, autoscaling, health, host networking, and Workload Identity need
   separate controls.
3. **Bridge appliance to Kubernetes**: a GCE collector decapsulates and forwards
   an authenticated bounded stream to Trawl. This adds a new transport,
   duplicate, confidentiality, and backpressure boundary.

No option is selected by this plan. A future specification must choose one and
explain how it conforms to the Talos/Kubernetes platform constraint. Simply
adding cluster nodes to an instance group is not an accepted design.

## Evidence and pass conditions

T061 writes `test/e2e/results/gcp-geneve-collector.md`. A collector design can
advance only when:

- every received outer packet is either decoded once or assigned a bounded
  rejection reason;
- inner header/payload digests match the source corpus for every supported
  matrix cell;
- duplicates, decoder drops, and analyzer-specific drops are separate;
- every source zone has independently observed receipt and recovery evidence;
- overload is bounded and visible; and
- cleanup leaves no forwarding rule, backend, health check, instance-group
  member, disk, or external evidence object from the experiment.

These conditions establish collector feasibility only. They do not resolve the
source-workload performance conflict.
