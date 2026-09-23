# GCP Packet Mirroring Performance Plan

**Date**: 2026-09-21

**Task**: T051, T052

**Status**: Method defined for an isolated experiment; not yet executed

## Question

Measure how Network Security Integration (NSI) direct-mode Packet Mirroring
changes the workload-facing packet path. The experiment is not capable of
making the currently documented source-side effect constitutionally compliant.
It quantifies that effect so a future decision can reject GCP with measured
evidence or evaluate an explicit exception with known bounds.

Google says matching packets make Compute Engine process the original and
mirrored packets at a slower rate, with the result depending on machine type,
packet size, and CPU utilization. It also advises against mirroring third-
generation machine families and later. A result that fails to detect a
difference does not override that provider statement; it establishes only the
sensitivity and outcome of the tested matrix.

Reference: [NSI out-of-band integration overview](https://docs.cloud.google.com/network-security-integration/docs/out-of-band/out-of-band-integration-overview)

## Safety and cost boundary

- Use a new, disposable consumer project and producer project under a named
  billing account. Record their numeric project numbers in the private run
  log, not in committed evidence.
- Set a budget alert before creating resources. Record the budget amount in the
  private run log and only the fact that a bound existed in committed evidence.
- Use no production VPC, peering, shared VPC, workload, service account,
  firewall policy, or collector.
- Create one region and at most two zones. Use direct mode only. Broker mode is
  Preview and is not part of the performance question.
- Inventory every resource before traffic begins. Cleanup must delete the
  mirroring rule first, verify it absent, and then delete the disposable
  projects or every inventoried dependency.
- Stop immediately if the original workload experiences unbounded packet loss,
  the collector loops traffic, resources appear outside the two projects, or
  spend exceeds the predeclared bound.

## Topology

```text
generator VM ---- measured flow ---- responder VM
     |                                  |
     +----- both VMs are disposable ----+

consumer VPC -> NSI direct mirror -> producer VPC
                                    -> zonal internal passthrough NLB
                                    -> collector instance group
```

The generator records application results and packet counts. The responder
records received packets and response latency. The collector records outer
GENEVE packets and successfully decoded inner packets. Cloud Monitoring is a
fourth, delayed observation and is not used as the workload truth source.

Pin all VMs to a machine type for a complete trial. Disable autoscaling and
automatic image updates. Record image IDs, kernel versions, NIC tier, MTU,
zone, CPU platform where exposed, and any placement policy.

## Treatments

Each cell uses this order, repeated with the order reversed on half the trials:

1. **Control A**: no endpoint-group association and no mirroring rule.
2. **Control B**: complete NSI producer and consumer dependencies, but the
   mirroring rule disabled.
3. **NSI direct**: the same rule enabled and confirmed by read-back.
4. **Recovery**: rule disabled again, followed by a new measurement window.

Control B separates the effect of deployed collector infrastructure from the
effect of a matching rule. Recovery detects a persistent side effect or an
experiment whose environment drifted during the run.

Legacy VPC Packet Mirroring is an optional fourth treatment only after the NSI
matrix completes. It gets an independent policy, teardown, and result section;
it must not coexist with NSI because NSI precedence would invalidate the
comparison.

## Required matrix

| Axis | Required values |
|---|---|
| Machine generation | one pre-third-generation family supported in the chosen region; one third-generation-or-later family |
| Shape | smallest shape that sustains the low load; one shape capable of the target high load |
| IP family | IPv4; IPv6 when supported by the complete topology |
| Packet size | 64, 256, 512, 1,024, and near-MTU payloads without fragmentation |
| Transport | long-lived TCP; short TCP connections; UDP constant-rate; UDP burst |
| Direction | generator-to-responder initiated; responder-to-generator initiated |
| Offered load | 10%, 50%, 80%, and 95% of measured control capacity |
| Source CPU load | idle/background only; 50%; 80% before traffic begins |
| Flow count | 1, 100, 10,000 concurrent flows where the shape supports them |
| Zone path | same-zone producer; one explicitly measured cross-zone producer path |

If quota or cost removes a matrix cell, committed evidence names the omitted
cell and the conclusion remains limited to the tested cells. It must not
replace an omitted value with an extrapolation.

## Trial procedure

For each cell and treatment:

1. Verify NTP-reported clock offset is within the test tolerance on generator,
   responder, and collector.
2. Read back the complete control plane and save a redacted inventory.
3. Warm the traffic generator for two minutes without recording results.
4. Run for at least ten minutes. This is long enough to span multiple
   one-minute provider metric batches and the documented visibility delay.
5. Wait five minutes before querying the final Cloud Monitoring window.
6. Cool down for two minutes and verify no background loss or CPU saturation.
7. Repeat at least five times. Randomize treatment order within each matrix
   cell, except that a control must always bracket the enabled treatment.
8. Re-run any trial affected by unrelated VM migration, collector restart,
   quota error, generator underrun, or responder overload, retaining the
   invalid result and its reason in the raw record.

## Measurements

### Workload-facing primary measurements

- achieved goodput and packets per second at generator and responder;
- application success/error count;
- packet loss and retransmissions;
- median, p95, p99, and maximum round-trip latency;
- jitter for constant-rate UDP;
- generator and responder CPU utilization, steal time, run queue, soft IRQ
  time, and NIC drop/error counters; and
- connection setup rate and timeout count for short TCP.

### Mirror-path diagnostic measurements

- outer GENEVE packets received by each collector;
- successfully decoded inner packets and bytes;
- malformed, duplicate, and dropped inner packets;
- per-endpoint-cookie and per-profile-ID counts;
- backend health transitions; and
- GCP mirrored packet, mirrored byte, and dropped packet metrics with exact
  query start, end, alignment, and retrieval times.

Collector saturation invalidates the mirror-path portion of a trial but does
not erase a workload slowdown. A collector must have at least 25% CPU and
packet-processing headroom at the highest accepted result, or the cell is
repeated with a larger collector.

## Analysis

- Compare NSI direct with both adjacent controls for the same immutable matrix
  cell. Never compare different machine types or zones as substitutes.
- Report absolute difference, percentage difference, and a 95% confidence
  interval for every primary measurement.
- Use equivalence testing with a predeclared engineering sensitivity of 1% for
  throughput and p99 latency. This is a measurement-resolution statement, not
  permission for a 1% traffic-path effect.
- Treat any treatment-correlated packet loss, application error, or timeout
  above both bracketing controls as a detected effect even when the percentage
  rounds below 1%.
- Publish every valid trial and aggregate; do not select the best run.
- Report a separate result for each matrix cell before any summary.

## Decision rules

### Current constitutional gate

The result is **blocked** while Google documents slower processing for matching
packets. No non-zero monitoring-induced delay, loss, redirection, or throughput
reduction can pass Constitution Principle I without an approved exception or
amendment. A statistically inconclusive result is `unmeasured`, not `no effect`.

The benchmark can support a compliant result only if Google first documents a
mode without the source-path effect and all measured treatment/control
differences are equivalent to zero at the experiment's stated sensitivity.

### Bounds for evaluating a proposed exception

These are guardrails for deciding whether an exception is even discussable;
they do not grant one:

| Measurement | Reject an exception proposal when |
|---|---|
| Throughput/goodput | lower 95% confidence bound is worse than control by more than 1% |
| p99 latency | upper 95% confidence bound is worse by more than 1% or 100 microseconds, whichever is larger |
| Packet loss | treatment exceeds both controls by any repeatable amount |
| Application errors/timeouts | any treatment-correlated increase is observed |
| Source CPU | treatment increases sustained utilization by more than 2 percentage points |
| Recovery | post-disable control does not return within the original control confidence interval |
| Coverage | collector receives less than 99.99% of packets known to have reached the responder, absent a provider-reported drop with the same count |

An exception proposal must use the worst valid cell, not the average. It must
also constrain eligible machine families, shapes, offered load, zones, and
traffic patterns to the measured envelope.

## Evidence artifact

T059 writes `test/e2e/results/gcp-packet-mirroring-performance.md` containing:

- immutable topology and software identifiers;
- the selected matrix and every omission;
- raw-result locations and hashes;
- all valid and invalid trials;
- provider metric query windows and retrieval lag;
- control/treatment analysis;
- cleanup inventory and verification time; and
- the constitutional result separately from any exception guardrail result.
