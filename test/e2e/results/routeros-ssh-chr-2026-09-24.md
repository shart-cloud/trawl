# RouterOS SSH profile: CHR lab probe, 2026-09-24

This is a **partial transport and refusal check**, not CRS328 hardware
acceptance. ADR-0014 remains Proposed.

The isolated KubeVirt VM `routeros-chr` was Running in
`routeros-fuzz` on `admin@talos-cluster`. Its read-only RouterOS resource
query reported board `CHR KubeVirt None` and RouterOS `7.24.4 (stable)`.
The test used a temporary localhost port-forward and the lab credential read
from the harness README in memory. No Secret was created, no management
egress rule was opened, and no credential or host key was committed.

A temporary Go test called the production `mikrotikssh.Provider` with a
public key pinned for this disposable VM:

| Check | Observed result |
| --- | --- |
| Observe with matching key | `ErrUnsupportedDevice` for the CHR board |
| Configure Ingress mirror with matching key | `ErrUnsupportedDevice` before a mirror write |
| Observe with a different valid public key | `ErrUntrustedDevice` before a profile query |

The test passed in 1.51 seconds. The temporary test, script, and port-forward
were removed. The public key was learned from the disposable VM during this
probe, so this does not prove an independently verified physical-switch pin.

The CHR has no CRS328 switch chip. Actual copied packets for Ingress, Egress,
and Both; reconciliation after drift and partial writes; a rotated hardware
host key; and finalizer deletion still require a disposable physical CRS328.
Use the exact management address in its opt-in SSH egress policy.
