# Single-capture pilot runbook

This runbook stops after one capture. It does not authorize a bulk run.

## Prerequisites

Provision these independently and out of band:

- `dataset-input-reader`, with `accessKeyID` and `secretAccessKey` keys. Its
  identity may read only the selected sealed pcap and label objects in the
  private MinIO staging bucket.
- `dataset-archive-writer`, with the same two key names. Its identity may write
  and verify only the selected archival keys in the private pcap R2 bucket.
- `dataset-output-writer`, with the same two key names. Its identity may write
  only `derived/trawl-envelope/*` and `labels/*` in the private derived bucket;
  it cannot read the MinIO staging or pcap archive buckets.
- `dataset-pilot-audit-client`, issued by cert-manager from the Trawl CA. This
  is an mTLS client identity for the audit sink, not an object-store credential.

The four Secrets must be distinct. None is the audit-ledger Secret. Verify the
Cloudflare token policies at their source; Secret names alone do not prove
bucket scope.

Fill `pilot-spec.example.json` with private object keys, independently computed
SHA-256 values, and digest-pinned images. Do not put credentials or a public
capture URL in the file.

## Render and execute exactly one Job

```sh
go run ./cmd/dataset-pilot-job < pilot-spec.json > /tmp/ctu13-pilot.json
kubectl apply -f /tmp/ctu13-pilot.json
kubectl -n trawl-system wait --for=condition=complete job/ctu13-pilot --timeout=4h
```

The local rendered manifest contains no packet data or credentials. The
analyzer's pcap copy and logs exist only in the Job's bounded `emptyDir`.
The sealed source is transient in private MinIO, while the archive sidecar
copies it independently to private R2. The Job has no Kubernetes API token and
no live observation/Loki output.

## Evidence to retain

Read the private completion manifest only after the Job completes. Record:

- the manifest's input and label identities, analyzer image digests, content
  digest, Trawl version/commit, and run interval;
- counts by log type and emitted/malformed/unsupported totals;
- label match rate and the joined-row sample, preserving unknown labels;
- the same-version Zeek comparison counts and every differing record hash;
- Kubernetes Job conditions and each container's termination state.

Save only redacted evidence under `test/e2e/results/`. Do not save the pcap,
raw analyzer logs, credentials, private endpoint, or public source URL in the
repository. Stop before selecting or scheduling another capture.
