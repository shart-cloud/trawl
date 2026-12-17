# Compatibility Proposal: Truthful Offline Observation Origin

**Status**: Approved — Option A

**Date**: 2026-09-29

## Finding

The main-branch Go type makes `tap` optional, but the normative
`trawl.observation/v1alpha1` JSON Schema conditionally requires it whenever
`source.kind` is `Zeek` or `Suricata`. The schema also requires
`target.node` for every observation.

That contract is correct for the current live sensor path. It cannot describe
an external R2 pcap truthfully:

- no `NetworkTap` observed the stored packets;
- the Kubernetes node that executes `zeek -r` is a processing location, not
  the network target where the packets were observed;
- the source capture may not carry trustworthy original sensor identity.

A boundary test normalized a valid 2011 Zeek conn record with an offline
observation point. The normalizer preserved its packet timestamp, but normative
schema validation rejected the record because `tap` and `target.node` were
absent. Adding fake values would pass validation by making false provenance
claims, contrary to Constitution Principles II and III.

The `ws1-observation-time` branch already proposes additive `delivery_mode`,
`lateness`, and `analysis_run` fields plus live-trigger guards. It still
requires `tap` for analyzer records and `target.node`, so merging it alone does
not resolve this blocker.

## Options

### A. New `trawl.observation/v1alpha2` origin union — recommended

Define an explicit, required origin discriminated union:

```json
{
  "origin": {
    "kind": "AnalysisRun",
    "analysis_run": {
      "uid": "pilot-...",
      "capture_id": "ctu-13-1",
      "content_digest": "sha256:..."
    }
  },
  "delivery_mode": "Reanalysis"
}
```

The other union member is `NetworkTap` and contains the existing tap and
target identity. `event_time` and `observed_at` keep their current meanings.
For an external analysis origin, physical target fields are optional and are
present only when the source manifest actually knows them.

Compatibility work required by ADR-0001:

1. Add a second normative schema and explicit Go representation; do not mutate
   the meaning of stored v1alpha1 records.
2. Keep live sensors writing v1alpha1 until live consumers and dashboards have
   dual-reader tests. The pilot may write v1alpha2 to Parquet only.
3. Port or merge the WS1 delivery/time guard so every reanalysis record is
   categorically trigger-ineligible before dedup, cooldown, or rate-limit
   accounting.
4. Add old-v1alpha1 fixture tests, v1alpha2 analysis-origin contract tests, and
   a rejection test for analyzer records carrying neither origin member.
5. Document downgrade behavior: v1alpha1-only readers reject v1alpha2 rather
   than silently interpreting a missing tap.

This costs a new schema version but preserves the existing target guarantee and
makes origin semantics explicit before more offline and cloud sources exist.

### B. Relax v1alpha1 conditionals and add `analysis_run`

Add the WS1 fields, allow Zeek/Suricata records with `analysis_run` to omit
`tap`, and make `target.node` conditional on a live/tap record.

Old records remain valid, so this looks additive at the JSON-property level.
It nevertheless weakens two existing v1alpha1 guarantees that consumers may
reasonably rely on: analyzer records always have a tap and every target has a
node. ADR-0001 says a breaking shape needs a new version. This option is not
recommended.

### C. Use a dataset wrapper that only resembles the envelope

Store packet time, flow, analyzer details, and replay provenance in a new
Parquet-only row type while making no `trawl.observation/*` claim.

This avoids an envelope change, but it fails the requested sink contract to
write normalized envelopes and creates a second normalization contract before
the general AnalysisJob design. This option is not recommended.

### D. Fabricate a tap and node

Use the Job name as a pseudo-tap and its scheduling node as the target. This is
rejected: both fields would be schema-shaped falsehoods. The node processed the
file but did not observe the traffic, and no NetworkTap existed.

## Decision

Option A is approved and is treated as a narrow ADR-0001 amendment coordinated with
the existing WS1 branch. The pilot remains Parquet-only and does not move live
sensor output to v1alpha2. Once the compatibility tests and trigger guard pass,
resume Phase 1 of the pilot. No R2 access, analyzer Job, audit action, or schema
change was performed before this decision was approved.
