---
title: "ADR-0019: Offline observations use a new origin-discriminated envelope"
description: Why stored-packet analysis uses trawl.observation/v1alpha2 instead of weakening v1alpha1 tap and target provenance.
---

**Status:** Accepted · **Date:** 2026-09-29 · **Amends:** ADR-0001

## Context

`trawl.observation/v1alpha1` requires every Zeek and Suricata record to name the
`NetworkTap` and target node that observed it. That is a useful live-evidence
guarantee. It cannot truthfully describe a pcap imported from an external
bucket: no Trawl tap observed those packets, and the node executing `zeek -r`
is a processing location rather than the place where the traffic was captured.

Making `tap` and `target.node` optional in v1alpha1 would keep old documents
valid but break an existing reader guarantee inside the same schema version.
Filling them with the Job name and scheduling node would be schema-valid false
provenance.

## Decision

Introduce `trawl.observation/v1alpha2` with an explicit origin union:

- `NetworkTap` contains the existing tap and target identities and requires
  `delivery_mode=Live`.
- `AnalysisRun` contains a run UID, capture ID and analyzer-content digest,
  permits a physical target only when it is actually known, and requires
  `delivery_mode=Reanalysis`.

Occurrence and processing clocks remain `event_time` and `observed_at`. Flow
and detail bodies retain their v1alpha1 meanings. The pilot writes v1alpha2 to
Parquet only. Live sensors continue writing v1alpha1 until every live consumer
has an explicit dual-reader migration.

The live policy engine rejects any schema version other than v1alpha1 before
policy lookup, deduplication, cooldown/rate accounting, audit or CaptureJob
creation. It also bounds occurrence-to-processing delay and serialized record
age. This is defense in depth; the dataset Job has no Loki or event-worker
output path.

## Compatibility

V1alpha1 is unchanged and all stored records retain their meaning. V1alpha1-only
readers reject or ignore v1alpha2 as unsupported; they must never coerce an
analysis origin into an empty live tap. A future live migration needs dual
reader tests before any producer changes version.

The v1alpha2 schema reuses v1alpha1's source, flow and detail definitions by
reference. Contract tests pin both published schemas and prove the origin union,
delivery-mode relationship and old-v1alpha1 acceptance.

## Consequences

The dataset path carries a second envelope type rather than adding nullable
provenance throughout the live type. Generic observation consumers must select
by `schema_version`. This is intentional: version selection is visible, while
silently changing what `target.node` means is not.

Rollback removes the dataset producer and v1alpha2-aware readers. No live
producer rollback is needed because live output remains v1alpha1. Existing
v1alpha2 Parquet remains self-identifying and can be read by the pilot tooling.
