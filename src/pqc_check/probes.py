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


# --- VPN client probes (Phase 3, evidence/spike/vpn-*) ----------------------
#
# Ping corroboration is parsed numerically: "100% packet loss" contains the
# substring "0% packet loss", so substring matching would misread a total
# loss as success. Counts come from the summary line only.

_PING_STATS = re.compile(r"(\d+) packets transmitted, (\d+) received")


def _ping_stats(text: str) -> tuple[int, int] | None:
    """Return (transmitted, received) from a ping summary line, or None."""
    match = _PING_STATS.search(text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


# --- swanctl (strongSwan IKEv2, RFC 9370 multi-ke) --------------------------

_SWANCTL_NO_PROPOSAL = "NO_PROPOSAL_CHOSEN"
_SWANCTL_ESTABLISHED = re.compile(
    r"^(\S+): #\d+, ESTABLISHED, (IKEv\d),", re.MULTILINE)
_SWANCTL_PROPOSAL = re.compile(
    r"^  ([A-Z0-9_-]+(?:/[A-Z0-9_-]+)+)\s*$", re.MULTILINE)
_SWANCTL_PEER_AUTH = re.compile(
    r"authentication of '(?!.*myself)([^']+)' with ([A-Z0-9_]+) successful")
_SWANCTL_ESP = re.compile(r"ESP:(\S+)")

_SWANCTL_KEX_TOKENS = {
    ("CURVE_25519", "KE1_ML_KEM_768"): "X25519MLKEM768",
    ("CURVE_25519", "KE1_ML_KEM_1024"): "X25519MLKEM1024",
    ("CURVE_25519",): "X25519",
}
_SWANCTL_KEX_PREFIXES = ("CURVE_", "KE0_", "KE1_", "KE2_", "KE3_", "KE4_",
                         "KE5_", "KE6_", "KE7_")


def _swanctl_kex(tokens: list[str]) -> tuple[str | None, list[str]]:
    """Split an IKE proposal into (key exchange label, cipher tokens).

    Key-exchange tokens are the CURVE_*/KEn_* members; everything else is
    cipher/PRF material. Only combinations recorded in lab evidence map to
    canonical labels.
    """
    kex = [t for t in tokens if t.startswith(_SWANCTL_KEX_PREFIXES)]
    cipher = [t for t in tokens if not t.startswith(_SWANCTL_KEX_PREFIXES)]
    label = _SWANCTL_KEX_TOKENS.get(tuple(kex))
    if label is None and kex:
        label = "+".join(kex)
    return (label if kex else None), cipher


def parse_swanctl(text: str) -> ProbeResult:
    """Parse `swanctl --initiate` + `swanctl --list-sas` output.

    strongSwan 6.0.4 (ubuntu:26.04) prints the IKE proposal with additional
    key exchanges as KE1_ML_KEM_768 etc. (RFC 9370 IKE_INTERMEDIATE), e.g.
    "AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/CURVE_25519/KE1_ML_KEM_768".
    A rejected negotiation prints "received NO_PROPOSAL_CHOSEN notify error".
    Anything else is "error" (INCONCLUSIVE), never a guessed verdict.
    """
    if _SWANCTL_NO_PROPOSAL in text:
        return ProbeResult(
            classification="rejected",
            alert="no_proposal_chosen",
            detail=_first_error_line(text) or "received NO_PROPOSAL_CHOSEN notify error",
        )
    established = _SWANCTL_ESTABLISHED.search(text)
    proposal = _SWANCTL_PROPOSAL.search(text)
    if established is None or proposal is None:
        return ProbeResult(classification="error",
                           detail="unrecognised swanctl output")
    tokens = proposal.group(1).split("/")
    kex, cipher_tokens = _swanctl_kex(tokens)
    auth_match = _SWANCTL_PEER_AUTH.search(text)
    esp_matches = _SWANCTL_ESP.findall(text)
    detail = f"IKE_SA {established.group(1)} established"
    if esp_matches:
        # The [CFG] selected-proposal line prints ESP:AES_GCM_16_128 with
        # underscores; the list-sas child line prints AES_GCM_16-128 - the
        # latter is the negotiated child SA, so the last match wins.
        detail += f"; ESP:{esp_matches[-1]}"
    return ProbeResult(
        classification="success",
        key_exchange=kex,
        authentication=auth_match.group(2) if auth_match else None,
        protocol=established.group(2),
        cipher="/".join(cipher_tokens) or None,
        detail=detail,
    )


# --- OpenVPN (TLS control channel, OpenSSL group selection) -----------------

_OPENVPN_CONTROL = re.compile(
    r"Control Channel: (TLSv[\d.]+), cipher \S+ (\S+?),.*?"
    r"key agreement: (\S+)")
_OPENVPN_COMPLETED = "Initialization Sequence Completed"
_OPENVPN_REJECTED = "TLS Error: TLS handshake failed"
_OPENVPN_SIG = re.compile(r"signature: ([A-Za-z0-9-]+)")

_OPENVPN_GROUP_NAMES = {"x25519": "X25519"}


def _normalise_group(value: str) -> str:
    return _OPENVPN_GROUP_NAMES.get(value, value)


def parse_openvpn_log(text: str) -> ProbeResult:
    """Parse an OpenVPN 2.7 client log (plus the appended ping summary).

    OpenVPN 2.7.0 has no --tls-groups option; group pinning happens through
    OPENSSL_CONF [system_default_sect]. On success it prints
    "Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384 ...
    key agreement: X25519MLKEM768" (lowercase "x25519" in the classical
    case). A rejected negotiation prints
    "Received fatal SSL alert: handshake failure" then
    "TLS Error: TLS handshake failed".
    """
    control = _OPENVPN_CONTROL.search(text)
    if control is not None and _OPENVPN_COMPLETED in text:
        sig = _OPENVPN_SIG.search(text)
        detail = f"negotiated {control.group(1)} {control.group(2)}"
        stats = _ping_stats(text)
        if stats is not None:
            detail += f"; tunnel ping {stats[1]}/{stats[0]} received"
            if stats[1] == 0:
                detail += " (data channel did not carry traffic)"
        return ProbeResult(
            classification="success",
            key_exchange=_normalise_group(control.group(3)),
            authentication=sig.group(1) if sig else None,
            protocol=control.group(1),
            cipher=control.group(2),
            detail=detail,
        )
    if _OPENVPN_REJECTED in text:
        stats = _ping_stats(text)
        detail = _first_error_line(text)
        if stats is not None:
            detail += f"; tunnel ping {stats[1]}/{stats[0]} received"
        return ProbeResult(
            classification="rejected",
            alert=_extract_alert(text),
            detail=detail,
        )
    return ProbeResult(classification="error",
                       detail="unrecognised openvpn output")


# --- WireGuard / Rosenpass (PQ pre-shared keys) ------------------------------
#
# rosenpass 0.2.3 prints nothing on success; the evidence is WireGuard's own
# state: `wg show <dev> dump` prints one 4-field interface line and one
# 8-field peer line per peer (pubkey, preshared-key, endpoint, allowed-ips,
# latest-handshake, transfer-rx, transfer-tx, keepalive), tab separated.

_WG_DUMP_LINE = re.compile(r"^\S+\t\S+\t\S+\t\S+(?:\t\S+\t\S+\t\S+\t\S+)?$",
                           re.MULTILINE)


def _wg_peer_lines(text: str) -> list[list[str]]:
    peers = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) == 8:
            peers.append(fields)
    return peers


def _wg_dump_present(text: str) -> bool:
    return any(len(line.split("\t")) == 4 for line in text.splitlines())


def _wg_ping_note(text: str) -> str:
    stats = _ping_stats(text)
    if stats is None:
        return ""
    note = f"; tunnel ping {stats[1]}/{stats[0]} received"
    if stats[1] == 0 and stats[0] > 0:
        note += " (tunnel did not carry traffic)"
    return note


def parse_rosenpass(text: str) -> ProbeResult:
    """Parse a Rosenpass probe: `wg show wg0 dump` plus corroboration.

    rosenpass 0.2.3 prints nothing on success; the PQ evidence is the wg
    peer preshared-key field holding a real base64 PSK (never "(none)").
    Because the dump may be taken before the first handshake (the spike
    evidence dumps first, pings after), a zero latest-handshake counter is
    corroborated by a later "latest handshake:" line or by successful ping
    replies. A PSK with no handshake evidence at all is "no_handshake";
    a missing peer or "(none)" means the PSK was never installed.
    """
    peers = _wg_peer_lines(text)
    if not peers:
        if _wg_dump_present(text):
            return ProbeResult(
                classification="rejected",
                alert="psk_not_installed",
                detail="wg dump shows no peer: PQ pre-shared key not installed"
                + _wg_ping_note(text),
            )
        return ProbeResult(classification="error",
                           detail="unrecognised rosenpass/wg output")
    psk, handshake = peers[0][1], int(peers[0][4])
    if psk == "(none)":
        return ProbeResult(
            classification="rejected",
            alert="psk_not_installed",
            detail="wg peer preshared-key is (none)" + _wg_ping_note(text),
        )
    stats = _ping_stats(text)
    corroborated = (
        handshake > 0
        or "latest handshake:" in text
        or (stats is not None and stats[1] > 0)
    )
    if not corroborated:
        return ProbeResult(
            classification="rejected",
            alert="no_handshake",
            detail="PQ pre-shared key installed but no WireGuard handshake"
            + _wg_ping_note(text),
        )
    return ProbeResult(
        classification="success",
        key_exchange="rosenpass-pqsk",
        detail="peer pre-shared key installed by rosenpass"
        + _wg_ping_note(text),
    )


def parse_wg_stock(text: str) -> ProbeResult:
    """Parse a stock WireGuard probe (no rosenpass).

    Stock WireGuard has no PQ mechanism, so a working tunnel with
    preshared-key "(none)" is "unsupported" evidence (the evaluator maps
    that to UNSUPPORTED, never FAIL).
    """
    peers = _wg_peer_lines(text)
    if not peers:
        return ProbeResult(classification="error",
                           detail="unrecognised wg output")
    psk, handshake = peers[0][1], int(peers[0][4])
    if psk == "(none)" and handshake > 0:
        return ProbeResult(
            classification="unsupported",
            detail="stock WireGuard tunnel up; preshared-key is (none) - "
            "no PQ mechanism exists to satisfy the policy",
        )
    return ProbeResult(
        classification="error",
        detail=f"unexpected stock wg state (psk={psk}, handshake={handshake})",
    )
