"""Versioned test-matrix documents.

A matrix is a JSON document (schema_version "1.0") listing test cases. Each
case names the client container/tool, the server profile, the policy to
judge the observation against, and the expected connection outcome. Loading
is strict: malformed matrices fail before any container is touched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path


class MatrixError(ValueError):
    """Raised when a matrix document is invalid."""


MATRIX_SCHEMA_VERSION = "1.0"
SERVICES = ("tls", "ssh", "vpn")
CLIENT_TOOLS = ("openssl", "curl", "ssh", "go", "swanctl", "openvpn",
                "rosenpass", "wg")
EXPECTED = ("success", "rejected")
# Allowed negative-assertion values. A rejection case may name the alert it
# expects; values come from genuine transcripts (evidence/spike/).
ALERTS = ("handshake_failure", "protocol_version", "tcp_close",
          "no_proposal_chosen", "psk_not_installed", "no_handshake")
CLIENTS = ("u2604", "u2204", "u2604go", "vpn")


@dataclass(frozen=True)
class MatrixCase:
    case_id: str
    service: str
    client: str
    client_tool: str
    server: str
    host: str
    port: int
    profile: str
    policy: str
    expected: str
    expected_alert: str | None = None  # alert a rejection must name
    options: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Matrix:
    name: str
    schema_version: str
    cases: list[MatrixCase]


def load_matrix(source: Path) -> Matrix:
    try:
        document = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise MatrixError(f"cannot read matrix {source}: {error}") from error
    if not isinstance(document, dict):
        raise MatrixError("matrix must be a JSON object")
    if document.get("schema_version") != MATRIX_SCHEMA_VERSION:
        raise MatrixError(f"schema_version must be '{MATRIX_SCHEMA_VERSION}'")
    name = document.get("name")
    if not isinstance(name, str) or not name:
        raise MatrixError("name must be a non-empty string")
    raw_cases = document.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise MatrixError("cases must be a non-empty array")

    seen: set[str] = set()
    cases: list[MatrixCase] = []
    for index, raw in enumerate(raw_cases):
        cases.append(_parse_case(index, raw, seen))
    return Matrix(name=name, schema_version=MATRIX_SCHEMA_VERSION, cases=cases)


def _parse_case(index: int, raw, seen: set[str]) -> MatrixCase:
    if not isinstance(raw, dict):
        raise MatrixError(f"case {index} must be an object")

    def required_string(key: str) -> str:
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            raise MatrixError(f"case {index}: {key} must be a non-empty string")
        return value

    case_id = required_string("case_id")
    if case_id in seen:
        raise MatrixError(f"duplicate case_id: {case_id}")
    seen.add(case_id)

    service = required_string("service")
    if service not in SERVICES:
        raise MatrixError(f"case {case_id}: service must be one of {SERVICES}")

    client = required_string("client")
    if client not in CLIENTS:
        raise MatrixError(f"case {case_id}: client must be one of {CLIENTS}")

    client_tool = required_string("client_tool")
    if client_tool not in CLIENT_TOOLS:
        raise MatrixError(
            f"case {case_id}: client_tool must be one of {CLIENT_TOOLS}")

    server = required_string("server")
    host = required_string("host")
    profile = required_string("profile")
    policy = required_string("policy")

    port = raw.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise MatrixError(f"case {case_id}: port must be an integer 1-65535")

    expected = required_string("expected")
    if expected not in EXPECTED:
        raise MatrixError(f"case {case_id}: expected must be one of {EXPECTED}")
    expected_alert = raw.get("expected_alert")
    if expected_alert is not None:
        if expected_alert not in ALERTS:
            raise MatrixError(
                f"case {case_id}: expected_alert must be one of {ALERTS}")
        if expected != "rejected":
            raise MatrixError(
                f"case {case_id}: expected_alert requires expected 'rejected'")

    options = raw.get("options", {})
    if not isinstance(options, dict):
        raise MatrixError(f"case {case_id}: options must be an object")

    return MatrixCase(
        case_id=case_id, service=service, client=client,
        client_tool=client_tool, server=server, host=host, port=port,
        profile=profile, policy=policy, expected=expected,
        expected_alert=expected_alert, options=options,
    )
