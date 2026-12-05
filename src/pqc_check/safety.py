"""Safety policy for destructive Proxmox operations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class SafetyError(ValueError):
    """Raised when a destructive operation fails a safety gate."""


@dataclass(frozen=True)
class LabResource:
    node: str
    ctid: int
    hostname: str
    bridge: str


def validate_teardown(
    state: dict[str, Any],
    confirmation: str,
    *,
    allowed_nodes: frozenset[str] = frozenset({"homelab"}),
) -> LabResource:
    """Validate every recorded identity field before returning a resource."""
    if state.get("project") != "pqc-interop-lab":
        raise SafetyError("project must be pqc-interop-lab")
    if state.get("managed") is not True:
        raise SafetyError("managed must be true")
    if state.get("type") != "lxc":
        raise SafetyError("type must be lxc")
    node = state.get("node")
    if node not in allowed_nodes:
        raise SafetyError("node is not in the approved homelab set")
    ctid = state.get("ctid")
    if isinstance(ctid, bool) or not isinstance(ctid, int) or not 100 <= ctid <= 999999:
        raise SafetyError("ctid must be an integer from 100 to 999999")
    if state.get("hostname") != "pqc-interop-lab":
        raise SafetyError("hostname must be pqc-interop-lab")
    if state.get("unprivileged") is not True:
        raise SafetyError("unprivileged must be true")
    if state.get("bridge") != "vmbr1":
        raise SafetyError("bridge must be the dedicated lab bridge vmbr1")
    expected = f"destroy pqc-interop-lab/{ctid}"
    if confirmation != expected:
        raise SafetyError(f"confirmation must exactly match '{expected}'")
    return LabResource(node, ctid, "pqc-interop-lab", "vmbr1")
