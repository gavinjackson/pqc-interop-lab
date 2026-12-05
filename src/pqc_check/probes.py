"""Parse genuine client probe output into structured observations.

The parsers are deliberately conservative: they report only fields that are
literally present in the captured bytes. Anything absent stays None so the
evaluator can mark it INCONCLUSIVE rather than guess. Classification uses
recorded rejection signatures only; unrecognised failures are "error" so the
evaluator reports INCONCLUSIVE instead of a false FAIL or PASS.
"""

from __future__ import annotations

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class ProbeResult:
    """Observed outcome of one client probe against one server profile."""

    classification: str  # "success" | "rejected" | "error"
    key_exchange: str | None = None
    authentication: str | None = None
    protocol: str | None = None
    cipher: str | None = None
    alert: str | None = None  # observed TLS alert name, or "tcp_close"
    detail: str = ""

# Recorded server-refusal signatures (from lab transcripts, evidence/spike/).
_REJECTION_PATTERNS = (
    "handshake failure",
    "no suitable key share",
    "no shared group",
    "no protocols available",
    "tlsv1 alert protocol version",
    "no matching key exchange method found",
    "Unable to negotiate",
    "unexpected eof while reading",  # TCP close without alert (evidence/spike/)
)

_OPENSSL_ALERT = re.compile(r"(?:ssl/tls|tlsv1) alert ([a-z ]+?)[:(]")
_CURL_ALERT = re.compile(r"TLS alert, ([a-z ]+?) \(")
_TCP_CLOSE = "unexpected eof while reading"


def _extract_alert(text: str) -> str | None:
    """Extract the TLS alert name from genuine client output.

    OpenSSL 3.5 prints e.g. "ssl/tls alert handshake failure:..." or
    "tlsv1 alert protocol version:..."; curl prints
    "TLS alert, handshake failure (552):". Returns the normalised name
    (underscores), or None when no alert line is present.
    """
    for pattern in (_OPENSSL_ALERT, _CURL_ALERT):
        match = pattern.search(text)
        if match is not None:
            return match.group(1).strip().replace(" ", "_")
    return None


def _failure_result(text: str) -> ProbeResult:
    classification = _classify_failure(text)
    alert = _extract_alert(text)
    if alert is None and classification == "rejected" and _TCP_CLOSE in text:
        alert = "tcp_close"
    return ProbeResult(classification=classification, alert=alert,
                       detail=_first_error_line(text))


def _classify_failure(text: str) -> str:
    lowered = text.lower()
    if any(pattern.lower() in lowered for pattern in _REJECTION_PATTERNS):
        return "rejected"
    return "error"


_S_CLIENT_GROUP = re.compile(r"^Negotiated TLS1\.3 group: (\S+)", re.MULTILINE)
_S_CLIENT_NEW = re.compile(r"^New, (TLSv[\d.]+|SSLv3), Cipher is (\S+)", re.MULTILINE)
_S_CLIENT_TEMP_KEY = re.compile(
    r"^(?:Server|Peer) Temp Key: ([A-Za-z0-9-]+),", re.MULTILINE)
_S_CLIENT_SIG = re.compile(r"Signature Algorithm: (\S+)")


def parse_s_client(text: str) -> ProbeResult:
    """Parse `openssl s_client` output.

    OpenSSL 3.5 prints "Negotiated TLS1.3 group: X" on success (or <NULL> on
    failure). OpenSSL 3.0 does not print that line; the negotiated key share
    is read from "Server Temp Key: X25519, 253 bits" instead.
    """
    session = _S_CLIENT_NEW.search(text)
    if session is None or session.group(2) == "(NONE)":
        return _failure_result(text)

    protocol = session.group(1)
    cipher = session.group(2)

    group = None
    group_match = _S_CLIENT_GROUP.search(text)
    if group_match is not None and group_match.group(1) != "<NULL>":
        group = group_match.group(1)
    if group is None:
        temp_key = _S_CLIENT_TEMP_KEY.search(text)
        if temp_key is not None:
            group = temp_key.group(1)

    auth = None
    sig = _S_CLIENT_SIG.search(text)
    if sig is not None:
        auth = sig.group(1)

    return ProbeResult(classification="success", key_exchange=group,
                       authentication=auth, protocol=protocol, cipher=cipher,
                       detail=f"negotiated {protocol} {cipher}")


_CURL_SSL_LINE = re.compile(
    r"SSL connection using (TLSv[\d.]+) / (\S+)(?: / (\S+))?(?: / (\S+))?"
)


def parse_curl_verbose(text: str) -> ProbeResult:
    """Parse `curl -v` output. The group name is present in the
    "SSL connection using ..." line for curl built against OpenSSL 3.5."""
    match = _CURL_SSL_LINE.search(text)
    if match is None:
        return _failure_result(text)
    protocol, cipher, group, _sig = match.groups()
    return ProbeResult(classification="success", key_exchange=group,
                       protocol=protocol, cipher=cipher,
                       detail=f"negotiated {protocol} {cipher}")


_SSH_KEX = re.compile(r"kex: algorithm: (\S+)")
_SSH_HOSTKEY = re.compile(r"Server host key: (\S+) SHA256:")
_SSH_CIPHER = re.compile(r"kex: client->server cipher: (\S+)")
_SSH_REMOTE_PROTO = re.compile(r"Remote protocol version ([\d.]+)")


def parse_ssh_verbose(text: str) -> ProbeResult:
    """Parse `ssh -vv` output. A failed negotiation still prints a
    "kex: algorithm: (no match)" line, so refusal signatures win first."""
    if "Unable to negotiate" in text or "no matching key exchange method found" in text:
        return ProbeResult(classification="rejected",
                           detail=_first_error_line(text))
    kex = _SSH_KEX.search(text)
    if kex is None or kex.group(1) == "(no":
        return _failure_result(text)
    hostkey = _SSH_HOSTKEY.search(text)
    cipher = _SSH_CIPHER.search(text)
    protocol = _SSH_REMOTE_PROTO.search(text)
    return ProbeResult(
        classification="success",
        key_exchange=kex.group(1),
        authentication=hostkey.group(1) if hostkey else None,
        cipher=cipher.group(1) if cipher else None,
        protocol=f"SSH-{protocol.group(1)}" if protocol else None,
        detail=f"negotiated kex {kex.group(1)}",
    )


def _first_error_line(text: str) -> str:
    for line in text.splitlines():
        if "error" in line.lower() or "alert" in line.lower():
            return line.strip()[:200]
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped:
            return stripped[:200]
    return ""
