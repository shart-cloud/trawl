# RouterOS SSH profile: physical CRS328 idle-port probe, 2026-09-24

This was a partial hardware acceptance run on the homelab core switch. It
proves the SSH profile's control and readback behavior on an actual CRS328,
but **does not prove copied packet direction or the PortMirror finalizer**.
ADR-0014 remains Proposed.

The switch reported board `CRS328-24P-4S+`, RouterOS `7.24.2 (stable)`,
one switch chip, and no active mirror. The test used the existing
`trawl-system/trawl-mikrotik-crs328` Secret, which External Secrets had
synchronized from Vault. The temporary Go probe read credentials into memory
and did not print, write, or commit them. It ran from WSL, so no cluster SSH
egress policy was applied. The exact-address opt-in manifest is
`config/dev/routeros-ssh-egress.yaml` for `192.168.0.2/32`.

The probe learned a temporary RSA SSH host-key pin from the device's network
endpoint (SHA256:6loMs09hWCw281gXWXTl/etx94CymNIsQITLM4JTTZc). It
matched a pre-existing WSL `known_hosts` entry last modified on
2026-09-22, but that entry's custody was **not independently verified**.
A different valid pin caused both
`Observe` and `Configure` to return `ErrUntrustedDevice` before any
mirror write. The actual switch key was not rotated.

The first pinned `Observe` exposed a profile bug: RouterOS
`print as-value` omits default `mirror-target=none` and false
`mirror-ingress`/`mirror-egress` fields. `print detail as-value` returned
all three explicitly. The production profile now uses `detail` for switch
and port snapshots; the pinned read then reported the correct empty baseline.

Four ports, `ether4`, `ether5`, `ether16`, and `ether24`, were confirmed
link-down immediately before configuration. All test writes used only these
ports. No existing mirror was displaced.

| Check | Physical result |
| --- | --- |
| Ingress, Egress, Both | Configured `ether4 → ether24` in each direction and read back the exact source direction. |
| Repeated reconciliation | Repeating each requested configuration issued zero switch writes. |
| Partial write and recovery | A test wrapper allowed the real clear of the old source, then injected failure before the target change. Readback showed the partial state (`ether24` target, no source); a later configure recovered to `ether5 → ether16` Both. |
| Manual drift | A direct SSH edit changed `ether5` to Ingress. `Observe` reported Ingress and did not match the requested Both. |
| Revert after drift | The provider's `Revert` cleared the source and target. An independent REST read confirmed final `mirror-target=none` and no mirrored source ports. |

All connected candidate receiver ports are members of the live
`bridgeLocal`; the spare targets were disconnected. MikroTik's
[Marvell Prestera mirroring guide](https://help.mikrotik.com/docs/spaces/ROS/pages/30474317/Marvell%2BPrestera%2Bswitch%2Bchip%2Bfeatures)
warns that a bridged mirror target can carry mirrored and ordinary traffic on
the same LAN. No connected isolated receiver was available, so no actual
copied packets were captured for Ingress, Egress, or Both. The cluster also
does not currently have the `portmirrors.trawl.cloud` CRD, so Kubernetes
creation, finalizer deletion, and exact-address egress behavior were not
tested. Before connecting a receiver to `ether24`, take that unused port
out of `bridgeLocal` for the bounded test, then restore its bridge membership
only after the mirror is cleared. A cabled isolated receiver and a test
installation are still required before this profile can be marked hardware
accepted.
