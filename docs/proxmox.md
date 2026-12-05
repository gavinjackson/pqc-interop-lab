# Proxmox deployment (UNTESTED)

The lab is designed to also run inside a single unprivileged LXC container
on the `homelab` Proxmox node. This document describes the intended
procedure. **It has not been executed**: the available Proxmox API token is
read-only, so container creation cannot be attempted or verified. Treat
every command below as a plan, not a tested runbook.

## Intended container

| Property | Value |
|---|---|
| node | homelab |
| type | lxc |
| ctid | allocate from the cluster (e.g. 107) |
| hostname | pqc-interop-lab |
| template | ubuntu 26.04 (matches the client images) |
| unprivileged | yes |
| bridge | vmbr1 (lab network) |
| nesting | required (Docker inside LXC: `features: nesting=1`) |

## Intended procedure

1. Create the unprivileged Ubuntu 26.04 container on `homelab` with
   `hostname=pqc-interop-lab`, attached to `vmbr1`, with nesting enabled.
2. Install Docker Engine + the Compose plugin inside the container.
3. Clone this repository and run `make doctor && make up && make matrix`.
4. Reports land in `reports/<run-id>/` inside the container; copy them out
   before teardown.

## Teardown safety gate

Container destruction is guarded by `safety.validate_teardown()`. The gate
requires, exactly:

- `project == "pqc-interop-lab"` and `managed is True`
- `type == "lxc"`, `node in {"homelab"}`
- integer `ctid` in 100-999999
- `hostname == "pqc-interop-lab"`, `unprivileged is True`, `bridge == "vmbr1"`
- a confirmation string exactly `destroy pqc-interop-lab/{ctid}`

Anything that fails the gate raises and the destroy path is not taken. The
gate is covered by unit tests (`tests/test_safety.py`).

## Open questions for a real attempt

- Whether the `homelab` node has an Ubuntu 26.04 LXC template cached.
- Whether nesting + the cgroup configuration on this Proxmox version allows
  Docker-in-LXC without `unprivileged: false` (it must stay unprivileged).
- Whether `vmbr1` has DHCP or needs a static address.
