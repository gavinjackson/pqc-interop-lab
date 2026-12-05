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
    resumed: bool | None = None  # None unless the probe attempted resumption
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

_OPENSSL_ALERT = re.compile(r"(?:ssl/tls|tlsv1|sslv3) alert ([a-z ]+?)[:(]")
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
_S_CLIENT_SESSION = re.compile(
    r"^(New|Reused), (TLSv[\d.]+|SSLv3), Cipher is (\S+)", re.MULTILINE)
_S_CLIENT_TEMP_KEY = re.compile(
    r"^(?:Server|Peer) Temp Key: ([A-Za-z0-9-]+),", re.MULTILINE)
_S_CLIENT_SIG = re.compile(r"Signature Algorithm: (\S+)")
_S_CLIENT_PEER_SIG = re.compile(r"^Peer signature type: (\S+)", re.MULTILINE)

# OpenSSL prints ML-DSA peer signature types as "mldsa44" etc.; the algorithm
# names (as in `openssl list -signature-algorithms`) are "ML-DSA-44" etc.
_MLDSA_NAMES = {
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
}


def _normalise_auth(value: str) -> str:
    return _MLDSA_NAMES.get(value.lower(), value)


def parse_s_client(text: str) -> ProbeResult:
    """Parse `openssl s_client` output.

    OpenSSL 3.5 prints "Negotiated TLS1.3 group: X" on success (or <NULL> on
    failure). OpenSSL 3.0 does not print that line; the negotiated key share
    is read from "Server Temp Key: X25519, 253 bits" instead.

    A resumption probe (-sess_out then -sess_in) prints one session summary
    line per connection. The LAST connection is the resumed one, so its
    "Reused, ..." line, group and temp key are decisive; a single summary
    line means resumption was not attempted (resumed stays None).
    """
    sessions = _S_CLIENT_SESSION.findall(text)
    if not sessions or sessions[-1][2] == "(NONE)":
        return _failure_result(text)

    state, protocol, cipher = sessions[-1]
    resumed = None
    if len(sessions) > 1:
        resumed = state == "Reused"

    group = None
    group_matches = [m for m in _S_CLIENT_GROUP.findall(text) if m != "<NULL>"]
    if group_matches:
        group = group_matches[-1]
    if group is None:
        temp_keys = _S_CLIENT_TEMP_KEY.findall(text)
        if temp_keys:
            group = temp_keys[-1]

    # TLS-level authentication is the leaf key's signature over the
    # handshake, printed as "Peer signature type" (OpenSSL 3.0 and 3.5).
    # The certificate "Signature Algorithm" line is only the issuer's
    # signature over the cert - for a mixed chain (PQ leaf, classical root)
    # it names the wrong algorithm, so it is a fallback only.
    auth = None
    peer_sig = _S_CLIENT_PEER_SIG.search(text)
    if peer_sig is not None:
        auth = _normalise_auth(peer_sig.group(1))
    else:
        sig = _S_CLIENT_SIG.search(text)
        if sig is not None:
            auth = _normalise_auth(sig.group(1))

    return ProbeResult(classification="success", key_exchange=group,
                       authentication=auth, protocol=protocol, cipher=cipher,
                       resumed=resumed,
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


# --- Go client probe (clients/go/pqc-probe.go, evidence/spike/go/) ---------
#
# The probe prints flat key: value lines from crypto/tls.ConnectionState.
# Go exposes the negotiated group (ConnectionState.CurveID), TLS version and
# cipher, and the peer certificate chain, but NOT the handshake-level
# (CertificateVerify) signature scheme. "Peer certificate signature
# algorithm" is the issuer's signature over the leaf - for a mixed chain it
# names the wrong algorithm - so authentication stays None and Go cases must
# not be policy-checked on authentication.

_GO_VERSION_MAP = {
    "0x0304": "TLSv1.3",
    "0x0303": "TLSv1.2",
}

_GO_HANDSHAKE_ERROR = re.compile(r"^Handshake error: (.*)$", re.M)
_GO_REMOTE_ALERT = re.compile(r"remote error: tls: ([a-z0-9 ]+?)(?:\.|$)")
_GO_TLS_VERSION = re.compile(r"^TLS version: (0x[0-9a-fA-F]+)$", re.M)
_GO_CIPHER = re.compile(r"^Cipher suite: (\S+)$", re.M)
_GO_CURVE = re.compile(r"^Curve: (\S+)$", re.M)
_GO_COMPLETE = re.compile(r"^Handshake complete$", re.M)


def parse_go_probe(text: str) -> ProbeResult:
    """Parse pqc-probe (Go crypto/tls) output.

    Success dialect (genuine transcript, go1.26.8):
        Go version: go1.26.8
        TLS version: 0x0304
        Cipher suite: TLS_CHACHA20_POLY1305_SHA256
        Curve: X25519MLKEM768
        Peer certificate signature algorithm: SHA256-RSA
        Peer public key algorithm: RSA
        Handshake complete
    Rejection dialect (server alert forwarded by Go):
        Go version: go1.26.8
        Handshake error: remote error: tls: handshake failure
    """
    if _GO_COMPLETE.search(text):
        version_match = _GO_TLS_VERSION.search(text)
        protocol = None
        if version_match is not None:
            protocol = _GO_VERSION_MAP.get(version_match.group(1))
        cipher_match = _GO_CIPHER.search(text)
        curve_match = _GO_CURVE.search(text)
        return ProbeResult(
            classification="success",
            key_exchange=curve_match.group(1) if curve_match else None,
            authentication=None,  # not observable from Go ConnectionState
            protocol=protocol,
            cipher=cipher_match.group(1) if cipher_match else None,
            alert=None,
            detail="go handshake complete",
        )

    error_match = _GO_HANDSHAKE_ERROR.search(text)
    if error_match is not None:
        alert_match = _GO_REMOTE_ALERT.search(error_match.group(1))
        if alert_match is not None:
            return ProbeResult(
                classification="rejected",
                alert=alert_match.group(1).strip().replace(" ", "_"),
                detail=error_match.group(1).strip(),
            )
        # A Go handshake failure without a recognised remote-alert dialect:
        # not a recorded rejection signature, so the evaluator must see
        # INCONCLUSIVE rather than a guessed FAIL.
        return ProbeResult(
            classification="error",
            detail=error_match.group(1).strip(),
        )

    return ProbeResult(classification="error", detail="unrecognised go probe output")
