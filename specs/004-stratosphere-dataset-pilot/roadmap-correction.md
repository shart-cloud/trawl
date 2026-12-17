# Draft roadmap correction

**Status**: Draft; do not describe the pilot as available until its real Job
has completed and this implementation is merged.

Insert this note at the start of Workstream 2:

> A narrow dataset-pilot path now runs a private bucket object through pinned
> Zeek and Suricata images in one tokenless Kubernetes Job and writes v1alpha2
> reanalysis envelopes and a separate label relation as private Parquet
> artifacts. It is intentionally not the `AnalysisJob` CRD described below: it
> has no controller, ring-buffer source, CaptureJob source, decryption material,
> arbitrary analyzer selection, or live/Loki replay. The general AnalysisJob
> and packet replay work in this workstream remain unbuilt. The pilot exists to
> validate the offline provenance, trigger-isolation, storage-boundary, labeling,
> and reproducibility contracts before that general API is designed.

This wording does not call the existing cluster-local corpus mirror or
PacketQuapture query scripts an AnalysisJob. Those utilities can move or query
R2 pcaps, but they do not run Trawl's normalizers, produce normative envelopes,
join labels, or enforce the pilot's three-credential boundary.
