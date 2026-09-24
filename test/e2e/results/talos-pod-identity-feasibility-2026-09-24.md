# Talos pod identity feasibility, 2026-09-24

This was a **read-only capability and identity-path check** on
`admin@talos-cluster`; no BPF program was loaded and no workload was changed.

| Evidence | Observed result |
| --- | --- |
| Node | `talos-node`, Talos v1.14.1, Linux `6.18.51-talos` |
| Cgroup and BPF filesystems | cgroup v2 and bpffs present |
| Kernel feature probe from Cilium agent | `cgroup_skb`, `cgroup_sock`, `cgroup_sock_addr`, and tracing program types available; `bpf_get_current_cgroup_id` reported |
| Existing attach evidence | `bpftool cgroup tree` showed Cilium socket programs attached at `/sys/fs/cgroup` |
| Pod identity path | Pod `routeros-fuzz/toolbox` had UID `25602061-0073-4bc2-92d8-cb36592edbf4`; the node exposed `/sys/fs/cgroup/kubepods/besteffort/pod25602061-0073-4bc2-92d8-cb36592edbf4` with inode `7083999` |

The check supports a disposable eBPF/cgroup prototype on this Talos node.
It does **not** prove that the cgroup ID observed for a real network event
maps to that Pod UID, or that the mapping survives pod churn, host networking,
NAT, and delayed records. ADR-0013 remains Proposed and no attribution code
should assign a Pod UID on this evidence alone.
