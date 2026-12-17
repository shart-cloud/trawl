---
title: "ADR-0018: Dataset reprocessing is ledgered evidence transformation"
description: Why an offline malware-dataset run gets a durable audit intent and outcome while its detailed reproducibility manifest remains in the derived-data bucket.
---

**Status:** Accepted for the single-capture pilot

## Context

An offline dataset run does not capture new packets, grant a download, or alter
live detection state. It does, however, retrieve a private malware capture,
execute selected analyzer code over it, attach training labels, and publish a
derived artifact that may later support a security conclusion. Treating the run
as unledgered research would make the durable evidence history unable to answer
who initiated that transformation, which exact run completed, or which
manifest describes it.

The write-once ledger is intentionally small and queryable. Per-record counts,
object lists, image digests, match statistics, and comparison results are too
large and too specific to turn into audit fields. They already belong together
in the run manifest beside the derived dataset.

## Decision

Treat an intentional dataset reprocessing run as a security-sensitive evidence
transformation:

- commit one `allowed` intent before the private pcap is retrieved;
- commit one `succeeded` or `failed` outcome when the workload can truthfully
  observe it;
- identify the run and capture in bounded structured audit fields; the audit
  schema has no manifest-key field, so the pilot does not smuggle one into a
  differently named field;
- keep the detailed reproducibility manifest in the private derived-data
  bucket, outside the audit-ledger bucket;
- give the workload only an mTLS audit client identity. It never receives the
  audit bucket name or credentials.

The manifest is written last and is the completion marker. An allowed record
without an outcome after abrupt pod loss means exactly what it says: the run
was authorized and its outcome was not durably reported. The pilot does not
invent success or failure to close that gap.

## Alternatives considered

### Research manifest only

Keep all provenance in the derived bucket and write nothing to the ledger.
This is simpler and appropriate for local experiments over non-sensitive test
data, but it loses accountable access and execution history for private malware
captures. Bucket access logs are provider-specific and do not carry Trawl's run
identity or decision vocabulary.

### Put the full manifest in the ledger

This makes one store authoritative but expands a bounded audit schema into a
dataset catalog, increases permanent ledger volume, and couples label and
analyzer metadata evolution to the audit compatibility contract.

### Ledger every output object or record

This adds volume without adding a stronger fact than the manifest digest and
completion record already provide. Partial-object truth is captured by absence
of the final manifest and by a failed outcome when one can be committed.

## Consequences

The audit action enum gains one low-cardinality dataset-run action. The pilot
Job needs a narrowly authorized audit client certificate, adding no object-store
authority. The derived bucket remains the detailed provenance source and must
retain manifests with their datasets. A future general `AnalysisJob` controller
should reconcile missing outcomes after pod loss; the single-run pilot records
that limitation rather than claiming such reconciliation exists.

Rollback removes the pilot workload and its audit client identity. Existing
ledger records remain immutable until their normal retention deadline, and
derived objects are removed only by their exact manifest keys.
