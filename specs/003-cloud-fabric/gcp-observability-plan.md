# GCP Packet Mirroring Observability Plan

**Date**: 2026-09-21

**Task**: T058

**Status**: Measurement and status design; not yet executed

## Truth model

Four observation points answer different questions and must not be collapsed:

```text
generator/destination counters
  -> did original workload traffic happen?

GCP VM mirroring metrics
  -> did GCP report copying or dropping packets at a selected VM?

collector GENEVE counters
  -> did an outer copy reach a collector and decode to an inner packet?

Suricata/Zeek counters
  -> did each analyzer accept and process that inner packet?
```

None substitutes for another. In particular, mirrored bytes do not prove
collector delivery, and collector health does not prove any selected VM was
mirrored.

## Provider metric contract

The following Compute Engine metrics use monitored resource `gce_instance`,
are `DELTA` `INT64` values, and are sampled every 60 seconds. Google documents
that samples may remain invisible for up to 240 seconds. The NSI monitoring
guide states the data is retained for six weeks.

| Metric suffix under `compute.googleapis.com` | Unit | Labels/meaning | Status use |
|---|---|---|---|
| `/mirroring/mirrored_packets_count` | packets | `ip_protocol` (`IPv4` or `IPv6`) | diagnostic packet count only |
| `/mirroring/mirrored_bytes_count` | bytes | `ip_protocol` | candidate observed mirrored bytes, subject to attribution proof |
| `/mirroring/dropped_packets_count` | packets | provider drop `reason` | loss evidence; never merge with successful packets |

Broker-mode endpoint-network metrics are Preview and excluded from the direct-
mode design. If they appear, the topology assumption is wrong.

References:

- [Compute Engine metric descriptors](https://docs.cloud.google.com/monitoring/api/metrics_gcp_c)
- [Monitor out-of-band integration](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/monitor-out-of-band-integration)

## Query rules

- Query by immutable numeric project and `gce_instance` labels for the selected
  VM. Record the zone and instance ID, but do not expose them as Prometheus or
  Loki labels.
- Use an alignment period no shorter than 60 seconds and preserve raw DELTA
  points before aggregation.
- End a measurement window at least 240 seconds before query time. A newer
  window is pending, not zero.
- Record requested start/end, returned point intervals, alignment, reducer,
  retrieval time, and any partial-series warning.
- Sum IPv4 and IPv6 only after retaining their separate values.
- Keep drop reasons as bounded structured provider data. Before any telemetry
  label use, enumerate and close the allowed reason set; unknown reasons map to
  `Other` in low-cardinality metrics while the original stays in evidence.
- A reset, missing point, permission failure, quota error, or monitoring outage
  makes the affected value nil/unmeasured. It does not create a zero delta.

## Attribution proof

The provider metrics are per VM, not per mirroring rule or `PortMirror`. A
metric window is attributable to one declaration only when all are true for
the full window plus the four-minute visibility allowance:

1. the VM's exact NIC and numeric instance identity are unchanged;
2. the complete effective mirroring-rule set is known at both ends and after
   every recorded policy operation in the window;
3. exactly one declaration selects every mirrored NIC contributing to that VM
   metric;
4. no legacy VPC Packet Mirroring policy applies;
5. target tag bindings and IP assignments did not change;
6. no unobserved control-plane interval exists; and
7. packet-family labels align with the declaration's measured coverage.

If one VM has multiple mirrored NICs or overlapping mirroring rules and their
contributions cannot be separated, the provider metric remains nil at the
declaration level. It may still appear in the investigation evidence with
scope `VM aggregate`.

## Collector measurements

Each collector exports monotonic counters keyed internally by bounded zone,
profile ID, endpoint cookie, result, and process epoch:

- outer GENEVE packets and bytes received;
- valid inner packets and bytes decoded;
- malformed outer/option/inner packets by closed reason;
- duplicate inner packets;
- queue/overload drops;
- packets offered to and accepted by Suricata;
- packets offered to and accepted by Zeek; and
- health/readiness transitions.

Endpoint cookie and profile ID are structured evidence fields, never metric
labels in Trawl's normal telemetry. A production design would aggregate them to
the bounded `PortMirror` and zone dimensions only after proving their mapping.

Counter reset creates a new epoch. Rates do not cross epochs. Missing exporter
data is unmeasured even when GCP reports mirrored packets.

## Candidate status mapping

The AWS data model establishes the required pointer semantics but its
`ActiveSessionHour` basis is not reusable for GCP. A future GCP specification
would need provider-specific observed usage without changing existing AWS
meaning:

| Observation | Candidate representation | Nil/zero rule |
|---|---|---|
| matching mirroring rules | provider resource list plus pointer count | nil when policy read incomplete; zero only after authoritative full read |
| mirrored bytes | `usage.mirroredBytes` with `scope`, window, and observed time | nil unless attribution proof passes; non-nil zero only with complete zero-valued points |
| mirrored packets | provider-specific optional pointer count | same |
| provider-dropped packets | provider-specific optional pointer count plus structured reasons | same; separate from collector loss |
| collector-received/decoded packets | collector observation block with zone and freshness | nil when collector unavailable; zero only for a complete canary/window |
| analyzer-accepted packets | analyzer observation block | never inferred from collector decode |
| billing basis | closed values for `DataProcessedGiB` and `DeploymentHour` | describes units only; not a charge |
| deployment count/hours | dependency observation with scope `SharedProducer` | never attributed to one declaration when deployment is shared |

`lastVerifiedTime` advances only after the entire required control-plane read.
Metric and collector observations carry their own timestamps. A fresh policy
read does not refresh a delayed metric, and a fresh metric does not prove the
policy still exists.

An eventual production status needs separate conditions for configuration,
provider activity, collector receipt, analyzer receipt, loss, and staleness.
One aggregate `Active` condition is true only when the specification defines
and verifies every required layer.

## Billing dimensions

Google documents two NSI charges:

- consumer data processing per GiB, attributed to the VM where the mirroring
  rule matched; and
- producer deployment usage per deployment-hour.

Cross-zone data transfer, internal load balancer, collector VM/disk, monitoring,
evidence storage, and analysis may add independent charges. Legacy VPC Packet
Mirroring has a separate basis.

Trawl may report the documented unit names, observed mirrored bytes, number of
verified producer deployments, and observation windows. It must not:

- multiply by a catalog price;
- claim mirrored bytes equal invoiced bytes without billing-export proof;
- allocate a shared deployment-hour to one declaration;
- include discounts, credits, taxes, currency, or forecasts; or
- report missing billing/metric data as zero spend.

Reference: [Network Security Integration pricing](https://cloud.google.com/products/network-security-integration/pricing)

## Experiment matrix

T064 compares the four observation layers for:

| Case | Expected focus |
|---|---|
| O01 sustained IPv4 traffic | stable provider/collector/analyzer ratios after visibility delay |
| O02 sustained IPv6 traffic | separate `ip_protocol` series and collector counts |
| O03 complete zero-traffic window | prove non-nil zero only after delayed window closes |
| O04 brief traffic shorter than one sample | determine batch visibility and attribution |
| O05 induced unhealthy collector | provider mirrored count versus collector absence/loss |
| O06 collector overload | provider success versus collector and analyzer drops |
| O07 provider-reported drop | retain reason and reconcile with missing collector packet IDs |
| O08 policy changed mid-window | declaration metric becomes unattributable |
| O09 tag binding changed mid-window | declaration metric becomes unattributable |
| O10 monitoring permission revoked | prior value stale; new value nil, never zero |
| O11 query before 240-second visibility allowance | pending/unmeasured then later resolved |
| O12 collector counter reset | new epoch; no negative delta |

## Acceptance for the research result

T064 writes `test/e2e/results/gcp-observability.md`. It passes as research only
when every metric's descriptor, scope, query window, visibility lag, reset
behavior, and attribution decision are recorded; provider, collector, and
analyzer loss remain separate; measured zero is demonstrated independently
from missing data; and billing units are reported without money.

An unattributable result is a valid research finding and an implementation
limitation. It is not a reason to copy an aggregate number into status.
