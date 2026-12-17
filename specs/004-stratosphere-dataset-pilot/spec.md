# Feature Specification: Stratosphere Dataset Pilot

**Feature Branch**: `[004-stratosphere-dataset-pilot]`

**Created**: 2026-09-29

**Status**: In implementation

**Input**: Stage one mixed CTU-13 capture in private MinIO, run it through
Trawl's Zeek and Suricata normalization path while independently archiving the
sealed input to private Cloudflare R2, write reproducible Parquet datasets and
labels to a separate R2 destination, and stop before any bulk run.

**Staging decision approved 2026-09-30**: Private MinIO is approved as bounded,
transient malware storage. This deliberately replaces the earlier requirement
that packet bytes exist only in a Job `emptyDir`. The analyzer still uses only
`emptyDir` as pod working storage; MinIO objects are evicted only after archival
and analysis are verified. ADR-0020 records the scope and cleanup invariant.

**Compatibility decision approved 2026-09-29**: The normative v1alpha1 schema
requires a `tap` for every Zeek/Suricata record and requires `target.node` for
every record. An external R2 pcap truthfully has neither. Implementation is
cannot represent that honestly. The approved v1alpha2 origin union is recorded
in [compatibility-proposal.md](./compatibility-proposal.md) and ADR-0019.

## User Scenarios & Testing

### User Story 1 - Reproduce One Offline Analysis (Priority: P1)

As a researcher, I can declare one bounded Kubernetes Job for one private pcap
object and receive normalized Parquet plus a manifest sufficient to reproduce
the run.

**Independent Test**: Run the Job against one mixed CTU-13 scenario, verify the
input SHA-256, compare Trawl's Zeek counts and records with a second invocation
of the same Zeek image, and verify every declared output object in private R2.

**Acceptance Scenarios**:

1. **Given** separate MinIO-reader, R2-archive, and R2-derived Secrets, **When**
   the Job runs, **Then** the sealed pcap and labels are read into an `emptyDir`, normalized
   envelope rows are written below
   `derived/trawl-envelope/<content-digest>/<capture-id>/`, and no input or
   analyzer output is persisted only to the private derived R2 destination.
2. **Given** a declared input SHA-256 or analyzer image digest that does not
   match reality, **When** the run starts, **Then** it fails without publishing
   a completed manifest.
3. **Given** a successful run, **When** its manifest is read, **Then** it names
   the pcap key and SHA-256, both analyzer image digests, analyzer-content
   digest, Trawl version and commit, run interval, output keys, and counts by
   analyzer log type.
4. **Given** the same pcap and Zeek image, **When** Trawl and the comparison
   invocation finish, **Then** their Zeek JSON records and counts agree or the
   report identifies every difference.

### User Story 2 - Keep Research Outside Live Detection State (Priority: P1)

As an operator, I can run old packet data without arming or evaluating a
`CapturePolicy`, creating a `CaptureJob`, consuming cooldown/rate-limit budget,
or entering the live deduplication window.

**Independent Test**: Render and execute the dataset path while an armed policy
fixture exists, then prove there is no event-worker or sensor output path, no
Kubernetes API credential in the pod, no Loki destination, and no change to
policy state, dedup state, rate-limit state, or CaptureJob count.

**Acceptance Scenarios**:

1. **Given** observations whose packet time is from 2011 through 2020, **When**
   the offline normalizer processes them, **Then** `event_time` remains the
   packet time and `observed_at` records current processing time.
2. **Given** that the normative envelope has no delivery-mode member, **When**
   a Parquet row is written, **Then** its dataset wrapper says
   `delivery_mode=replayed` without changing `trawl.observation/v1alpha1`.
3. **Given** any offline record, **When** the Job completes, **Then** it has not
   been sent to Loki or any live observation input, so old timestamps cannot
   move a Loki cursor or enter policy cooldown, rate-limit, or dedup state.

### User Story 3 - Join Flow Labels Without Inventing Benign Data (Priority: P1)

As a model builder, I can join Stratosphere flow labels to Zeek connection
records and see the match quality for the capture.

**Independent Test**: Join a fixture containing exact Community ID matches,
fallback 5-tuple/time-window matches, background rows, and unmatched Zeek
connections; verify precedence, direction handling, labels, and reported rate.

**Acceptance Scenarios**:

1. **Given** a compatible Community ID on both records, **When** labels are
   joined, **Then** that exact key wins over fallback matching.
2. **Given** no compatible Community ID, **When** a direction-independent
   5-tuple and connection time overlap the labeled flow window, **Then** the
   Zeek connection receives that source label and records fallback provenance.
3. **Given** an unmatched connection or a CTU-13 `Background` label, **When**
   labels are written, **Then** the training label is `unknown`, never benign.
   CTU-13 `To-Botnet` and `To-Normal` labels are also `unknown`; only
   `From-Botnet` is malicious and only `From-Normal` is benign.
4. **Given** a completed join, **When** the report is read, **Then** it gives
   matched, unmatched, Community-ID, fallback, background-as-unknown, and total
   connection counts plus the match rate.

## Requirements

- **FR-001**: The analysis pilot MUST be a declarative Kubernetes Job with
  `automountServiceAccountToken: false`, `restartPolicy: Never`, bounded
  resources, and `emptyDir` as its only packet/log working storage.
- **FR-002**: The Job MUST use distinct Secrets for MinIO input reads, archival
  R2 writes, derived-output R2 writes, and audit mTLS. It MUST NOT mount or
  reference the audit-ledger bucket credential. Each object-store identity MUST
  be scoped to its named bucket and role.
- **FR-003**: The MinIO staging and both R2 buckets MUST remain private. The path MUST use the S3 API
  and MUST NOT produce, accept, or log a public or presigned pcap URL.
- **FR-004**: Offline records MUST never enter the sensor stdout/Loki/event
  worker path and MUST never mutate live policy evaluation state.
- **FR-005**: Normalization MUST reuse `internal/observation`; the normative
  envelope MUST remain unchanged. A needed envelope change stops this feature
  for the ADR-0001 compatibility process.
- **FR-006**: Parquet rows MUST contain the complete normalized envelope and an
  explicit `replayed` delivery marker outside that envelope.
- **FR-007**: Normalized output MUST use
  `derived/trawl-envelope/<analyzer-content-digest>/<capture-id>/` and joined
  labels MUST use `labels/<capture-id>.parquet`.
- **FR-008**: Publication MUST be all-or-truthful: data objects may precede the
  manifest, but the manifest is written last and is the only completion marker.
- **FR-009**: One allowed audit intent MUST precede input retrieval and one
  succeeded or failed outcome MUST describe the run when the workload can
  report it. An abrupt pod loss leaves a truthful intent without inventing an
  outcome.
- **FR-010**: The Job receives only an audit mTLS client identity; only the
  controller-manager retains audit bucket credentials.
- **FR-011**: The manifest MUST satisfy all identity fields in User Story 1 and
  MUST record malformed and unsupported analyzer records separately from
  emitted records.
- **FR-012**: Label joining MUST prefer Community ID, fall back to a
  direction-independent 5-tuple plus time overlap, and map both unmatched and
  mixed-capture background traffic to `unknown`.
- **FR-013**: A pilot report MUST include sample joined rows, label match rate,
  counts versus the same-version plain `zeek -r` run, and every differing
  record or an empty difference set.
- **FR-014**: Bulk scheduling, recurring triggers, multi-object enumeration,
  ring buffers, decryption, and a general `AnalysisJob` CRD are out of scope.
- **FR-015**: The loader MUST expose an input object to analysis only after its
  SHA-256 is known. The analysis Job MUST archive that sealed pcap and labels to
  R2 concurrently with analyzer execution and verify archival before publishing
  its completion manifest.
- **FR-016**: MinIO staging is transient. Eviction MUST occur only after the pcap
  archive and derived manifest are both verified; a failed or unknown run MUST
  retain the staged object for bounded retry or explicit investigation.

## Success Criteria

- **SC-001**: One mixed CTU-13 capture completes from private MinIO staging to
  independently verified private R2 pcap archival plus private R2 Parquet,
  label file, manifest, and comparison report.
- **SC-002**: The no-trigger automated test observes zero new CaptureJobs and
  byte-for-byte unchanged policy accounting/dedup fixtures.
- **SC-003**: Every emitted record retains its analyzer timestamp, including
  records dated 2011-2020, and every row is marked `replayed` outside the
  normative envelope.
- **SC-004**: The pilot reports an exact numeric label match rate and exact
  per-log record counts; no required gate is reported as passed unless its
  command and evidence exist.
- **SC-005**: The pilot is stopped after this one capture pending explicit
  operator approval for any bulk run.
