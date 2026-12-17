---
title: "ADR-0020: Private MinIO is transient dataset staging"
description: Why dataset imports land in bounded private MinIO before analysis and archival, and what must be true before they are evicted.
---

**Status:** Accepted for the single-capture pilot

## Context

The first pilot design allowed malware packet bytes only in a Job `emptyDir`
and expected the source pcap to exist in R2 before analysis. The operator chose
instead to use the cluster's private MinIO as the ingestion seam: dataset
loaders can fill it incrementally, Trawl can analyze a sealed object, and a
separate path can archive the same identity to R2 while analysis runs.

MinIO is backed by a local-path PVC. Calling it ephemeral would be false: bytes
survive the loader pod and occupy node storage until explicitly deleted. It is
therefore transient storage with a retention invariant, not pod scratch space.

## Decision

- A loader writes a pcap and its labels to a private MinIO staging bucket.
- An object becomes eligible for analysis only after upload completes and its
  SHA-256 identity is recorded. Partial keys are never analysis inputs.
- The analysis Job reads the sealed object into bounded `emptyDir` using a
  read-only MinIO identity.
- A native sidecar archives that immutable local copy to the private pcap R2
  bucket while Zeek and Suricata run. It has an archive-only identity; analyzers
  receive no object-store credential.
- The derived publisher uses a different R2 identity and writes the run
  manifest last.
- Staging eviction is allowed only after both the archival object and derived
  completion manifest have been verified. Failure or unknown outcome retains
  the staged object for a bounded retry or explicit investigation.
- A future Temporal batch workflow may admit up to 200 GiB of source work, but
  that is an accounting limit, not permission to keep 200 GiB resident. The
  current MinIO PVC is 20 GiB, so captures must advance and evict incrementally.

## Consequences

The pilot uses four distinct identities: MinIO staging reader, R2 archive
writer/verifier, R2 derived writer/verifier, and audit mTLS client. The loader's
MinIO writer is a fifth identity outside the analysis Job. MinIO capacity,
retention, and deletion become observable workflow facts rather than informal
cleanup. The single-capture pilot does not claim Temporal orchestration or
automatic eviction until those paths are implemented and executed.

Rollback stops new loader and analysis Jobs. Staged objects are removed only by
their exact verified keys; no bucket-wide purge is implied. Archival and
derived R2 objects follow their own retention policies.
