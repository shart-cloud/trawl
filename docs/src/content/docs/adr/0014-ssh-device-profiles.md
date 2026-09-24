---
title: "ADR-0014: SSH device profiles keep commands in reviewed code"
description: A pinned SSH transport can manage a switch only through a model-specific mirroring profile.
---

**Status**: Proposed pending a CRS328 hardware acceptance run · **Date**: 2026-09-24 · **Requirements**: FR-057 through FR-060

## Context

The existing MikroTik provider uses RouterOS 7 HTTPS REST. Some deployments
cannot expose that service but can reach the switch through SSH. SSH is a
transport, not a common switch mirroring API: command syntax and mirror
capabilities differ by device family. PortMirror remains the one resource
authorized to make these changes.

The reference CRS328 has one switch chip, a global mirror target, and per-port
ingress and egress flags. RouterOS CLI can serialize print-as-value output to
JSON. These are the assumptions of the first SSH profile, not claims about all
SSH-capable switches.

## Decision

1. Register MikroTikRouterOS7SSH as a separate provider. Its first profile
   accepts only the reference CRS328 model on RouterOS 7 with one switch chip
   and the required mirroring fields. A new device family needs another
   reviewed profile and acceptance test.
2. Keep transport and command semantics separate. The shared SSH transport
   verifies a host public key pinned in the device Secret and bounds connection,
   command time, and output size. Commands are compiled in the profile. No
   command text or template comes from a PortMirror or Secret.
3. Keep the existing Configure, Observe, Revert, finalizer, device contention,
   and audit path. Active requires readback of each source's direction as well
   as the target. Unknown hardware and incomplete capabilities are refused
   before writing.
4. Do not open controller SSH egress by default. An installation that enables
   the provider applies an explicit egress policy for the device management
   address. The sample uses a documentation address and is not deployed by
   the base kustomization.
5. Require a disposable hardware acceptance run before moving this ADR to
   Accepted. The run must show real copied packets, direction changes,
   idempotent reconcile, host-key refusal, and verified revert.

## Lab probe

A 2026-09-24 CHR 7.24.4 KubeVirt probe exercised the production provider over
pinned-key SSH. It refused the CHR board for read and configure and refused a
wrong host key before a profile query. This is partial transport evidence only;
see `test/e2e/results/routeros-ssh-chr-2026-09-24.md`. The CRS328 packet and
recovery acceptance run remains required, so this ADR is still Proposed.

## CRS328 idle-port probe

The 2026-09-24 physical probe used the Vault-synced credential for the
homelab CRS328 running RouterOS 7.24.2. It found that plain `print as-value`
omits default mirror fields; the profile now uses `print detail as-value`.
On link-down ports, pinned SSH readback, wrong-key refusal, all three
configured directions, zero-write repeat reconciliation, partial-write
recovery, manual direction drift, and provider revert passed. Independent REST
readback confirmed the original empty mirror state was restored. See
`test/e2e/results/routeros-ssh-crs328-2026-09-24.md`.

No isolated connected receiver was available, so no copied packets were
observed. The cluster has no PortMirror CRD, preventing a finalizer deletion
test. The temporary SSH pin matched an older local `known_hosts` entry,
but the entry's custody was not independently verified. This ADR remains
Proposed until those gates pass.

## Consequences

A reusable connection method does not imply support for every SSH switch.
The pinned key and the fixed command profile narrow who the controller talks
to and what it asks, although the RouterOS account still has more authority
than a mirror-only role could express. Failure to read back or revert holds
the PortMirror in a non-active state or keeps its finalizer.

The static network policy cannot derive a destination from a Secret. Each
deployment must add a narrow, reviewed egress rule for its device address.
