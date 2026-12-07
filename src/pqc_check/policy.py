"""Versioned policy loading and validation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


class PolicyError(ValueError):
    """Raised when a policy document is invalid."""


@dataclass(frozen=True)
class Policy:
    schema_version: str
    policy_version: str
    name: str
    service: str
    key_exchange: dict[str, Any]
    authentication: dict[str, Any]
    protocol: dict[str, Any]


def _algorithm_rule(document: dict[str, Any], field: str) -> dict[str, Any]:
    value = document.get(field, {})
    if not isinstance(value, dict):
        raise PolicyError(f"{field} must be an object")
    if value:
        algorithms = value.get("any_of")
        if not isinstance(algorithms, list) or not algorithms or not all(
            isinstance(item, str) and item for item in algorithms
        ):
            raise PolicyError(f"{field}.any_of must be a non-empty string array")
    return value


def load_policy(path: str | Path) -> Policy:
    """Load a policy without silently accepting unknown schema versions."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PolicyError(f"cannot read policy {source}: {error}") from error
    if not isinstance(document, dict):
        raise PolicyError("policy must be a JSON object")
    if document.get("schema_version") != "1.0":
        raise PolicyError("schema_version must be '1.0'")
    policy_version = document.get("policy_version")
    if not isinstance(policy_version, str) or not _SEMVER.fullmatch(policy_version):
        raise PolicyError("policy_version must be semantic version x.y.z")
    name = document.get("name")
    if not isinstance(name, str) or not name:
        raise PolicyError("name must be a non-empty string")
    service = document.get("service")
    if service not in {"ssh", "tls", "vpn"}:
        raise PolicyError("service must be 'ssh', 'tls' or 'vpn'")
    return Policy(
        schema_version="1.0",
        policy_version=policy_version,
        name=name,
        service=service,
        key_exchange=_algorithm_rule(document, "key_exchange"),
        authentication=_algorithm_rule(document, "authentication"),
        protocol=_algorithm_rule(document, "protocol"),
    )
