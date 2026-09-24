---
title: "ADR-0008: Occurrence and pipeline time are separate clocks"
description: Trawl stores producer occurrence time and first normalization time, and uses the latter for delivery cursors.
---

**Status**: Accepted (implementation and live validation pending) · **Date**: 2026-09-24 · **Requirements**: FR-009 through FR-016, FR-026 through FR-034

## Context

The v1alpha1 envelope already has `event_time` and `observed_at`. The names
exist, but their consumer contract is incomplete. Alloy currently uses
`event_time` as the Loki entry timestamp, so an alert emitted from an old
packet can arrive behind the worker's event-time cursor. A finite overlap
cannot cover arbitrary offline reanalysis. Renaming the two JSON fields would
also break records and dashboards without adding information.

## Decision

- `event_time` is the source's best timestamp for when the network event
  occurred. It remains unchanged through delivery and reanalysis. Investigation
  timelines, flow correlation, and evidence snapshots use it. It can be before
  or after `observed_at` because producer and cluster clocks can disagree.
- `observed_at` is the time Trawl first normalized this delivery. It is the
  pipeline-entry clock, not the exact instant Loki committed the entry. The
  normalizer sets it once; replay of a serialized observation preserves it.
  A new analysis pass creates a new delivery with a new `observed_at` and
  retains the original `event_time`.
- Loki entry timestamps for new observations use `observed_at`. The alert
  query cursor and its bounded replay window therefore use the Loki timestamp,
  while an analyst reads `event_time` from the envelope for the occurrence
  timeline. The cursor's persisted shape carries a clock discriminator; an
  old event-time cursor cannot be interpreted as a new pipeline-time cursor.
  It resets to the bounded lookback and reports a gap.
- Capture rate limits use CaptureJob request/creation time, because they
  protect current cluster capacity. Hubble threshold windows use
  `observed_at`, because they measure the rate the worker received. Stable
  record IDs and Hubble reconnect identity use `event_time`. The existing
  Suricata CaptureJob deduplication key uses its serialized `observed_at`;
  changing that key would reauthorize captures already represented by jobs.
  Before offline records can trigger capture, the key must be migrated with
  an old-job lookup and tested against persisted jobs.
- A record with `observed_at - event_time > 5 minutes` is *suspected
  delayed or clock-skewed*, never silently dropped. The classification does
  not claim which clock was wrong. A long-lived Zeek connection summary may
  naturally have an old occurrence time; its marker is diagnostic, not a
  declaration that the record is invalid. Future windowed sources need their
  own interpretation of the marker. This five-minute bound guards live
  triggers; it does not set the cursor overlap or limit evidence retention.
- The additive v1alpha1 fields `delivery_mode`, `lateness`, and
  `analysis_run` distinguish new live and reanalysis records. A reanalysis
  record requires a run UID and pinned content digest. Old records without
  these fields mean first-pass live output. Live CapturePolicy evaluation
  refuses reanalysis, records outside the five-minute source/pipeline bound,
  and serialized entries older than the 15-minute alert lookback; WS2
  must supply real run provenance before it produces offline observations.

A pipeline backlog longer than the cursor overlap can still write an old
`observed_at` after the cursor moved past it. The worker must report a source
gap when its bounded lookback or query limit cannot prove coverage. WS1 live
acceptance must measure this delivery bound and exercise a deliberately
out-of-order batch through Alloy and Loki; a unit test alone does not prove it.
A full query page can also contain only identities from the overlap and stall
forward progress. Before declaring live coverage complete, the worker must
page through that case or report a source gap; its current backlog log alone
does not establish that newer alerts were examined.

## Alternatives considered

- Keep Loki indexed by `event_time`: useful for a default timeline, but
  arbitrary late occurrences cannot be found by a bounded polling cursor.
- Replace `event_time` and `observed_at` with new names in place: a
  breaking change for no new clock information.
- Treat `observed_at` as a guaranteed Loki commit time: the sensor cannot
  know when Alloy and Loki will finish delivery.

## Compatibility and rollback

The two timestamp names stay unchanged. The three new fields are additive
within v1alpha1, and old records without them remain schema-valid. The
pipeline and cursor clock change together. Existing Loki entries retain their
old timestamps; a transition run must read the bounded overlap, record any
uncovered gap, and never claim historical replay completeness. Rollback of the
new cursor requires the same bounded reset. Observation schema versions are
independent of Kubernetes CRD API versions (ADR-0017).
