---
title: "ADR-0017: Promote Kubernetes APIs only with lossless conversion"
description: Observation envelope revisions do not force a CRD version bump; a breaking CRD change needs a tested storage and conversion plan.
---

**Status**: Accepted (policy for future API promotion) · **Date**: 2026-09-24 · **Requirements**: API compatibility and upgrade safety

## Context

The roadmap proposed a simultaneous `trawl.cloud/v1alpha1` to `v1beta1`
promotion with `v1alpha1` as the conversion hub. That couples two separate
versioned contracts. Observation records are JSON stored in Loki, not
Kubernetes custom resources. WS1 clarifies existing observation timestamps;
it does not require a new CRD shape or a conversion webhook.

Several later workstreams may change NetworkTap, CaptureJob, CapturePolicy, or
PortMirror. A new AnalysisJob kind can also debut at its own served version.
FR-056 calls for one deliberate promotion for the cumulative CRD changes.
That promotion is independent of the observation envelope revision.

## Decision

1. Keep `trawl.cloud/v1alpha1` served and stored while changes are additive
   and old objects keep their meaning. Test defaulting against stored old
   objects before adding a field. Version the observation envelope separately.
2. Release the cumulative breaking CRD changes through one coordinated
   `v1beta1` promotion, with a per-kind field mapping. Use `v1beta1` as the storage and conversion hub
   only after it can represent every supported field. Serve `v1alpha1` during
   migration only where conversion can round-trip without losing user intent,
   status evidence, or immutable references.
3. Install and verify the conversion webhook before switching the storage
   version. Test create, get, list, watch, update, status updates, and old
   stored-object conversion in both served versions. Migrate stored objects,
   inspect `status.storedVersions`, and remove a served version only in a
   separately announced removal.
4. If a new field cannot be represented through `v1alpha1`, supply a tested
   bounded preservation mechanism or keep that feature unavailable until old
   clients are retired. A down-conversion that silently drops it is forbidden.
5. Rollback must keep serving every version still present in storage. No
   routine rollback removes the CRD or evidence objects.

The exact fields and conversion code are assembled as the workstreams mature.
The release gate is one migration that converts existing objects without manual
manifest edits (FR-056, SC-016). This ADR fixes the decision boundary now; it
does not deploy a speculative webhook.

## Alternatives considered

- Promote all CRDs because the observation envelope evolves: rejected because
  the envelope has its own schema version and is not a Kubernetes API object.
- Use `v1alpha1` as a hub merely because it exists first: rejected because
  a hub must preserve future fields through conversion.
- Change an incompatible field in-place within `v1alpha1`: rejected because
  a stored object could change meaning after an operator upgrade.
