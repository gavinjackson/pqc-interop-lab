"""Matrix runner: execute probe cases against the lab and build a report.

Every case stores the raw captured bytes under reports/<run_id>/raw/ before
any parsing happens, so every verdict can be traced back to real client
output. Parsers never invent evidence: unrecognised output classifies as
"error" and the evaluator marks the case INCONCLUSIVE.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import time

from . import capture, pcap
from .evaluator import Observation, evaluate
from .matrix import Matrix, MatrixCase
from .policy import load_policy
from .probes import (
    parse_curl_verbose,
    parse_go_probe,
    parse_openvpn_log,
    parse_rosenpass,
    parse_s_client,
    parse_ssh_verbose,
    parse_swanctl,
    parse_wg_stock,
)
from .report import CaseResult

CLIENT_IMAGES = {
    "u2604": "ubuntu:26.04",
    "u2204": "ubuntu:22.04",
    "u2604go": "ubuntu:26.04 (golang-1.26-go)",
    "vpn": "ubuntu:26.04 (strongSwan/OpenVPN/WireGuard/rosenpass)",
}
PROBE_TIMEOUT_SECONDS = 30

_VERSION_COMMANDS = {
    "openssl": "openssl version",
    "curl": "curl --version | head -n1",
    "ssh": "ssh -V 2>&1",
    "go": "pqc-probe -version",
    "swanctl": "swanctl --version 2>&1 | grep strongSwan",
    "openvpn": "openvpn --version | head -n1",
    "rosenpass": "rosenpass --version 2>&1 | head -n1",
    "wg": "wg --version",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _docker_exec(client: str, shell_command: str) -> tuple[int, str]:
    completed = subprocess.run(
        ["docker", "exec", f"lab-client-{client}", "bash", "-c", shell_command],
        capture_output=True, text=True,
        timeout=PROBE_TIMEOUT_SECONDS + 30,
    )
    output = completed.stdout + completed.stderr
    return completed.returncode, output


def resolve_client_versions(matrix: Matrix) -> dict[tuple[str, str], str]:
    """Genuine tool versions from each client container, per tool used."""
    versions: dict[tuple[str, str], str] = {}
    needed = {(case.client, case.client_tool) for case in matrix.cases}
    for client, tool in sorted(needed):
        code, output = _docker_exec(client, _VERSION_COMMANDS[tool])
        raw = output.strip().splitlines()[0] if output.strip() else "unknown"
        image = CLIENT_IMAGES.get(client, client)
        versions[(client, tool)] = (
            f"{raw} ({image})" if code == 0 else f"unavailable ({image})"
        )
    return versions


def probe_path(run_id: str, case_id: str) -> str:
    """Run-scoped request path for a probe.

    Lab containers persist between runs, so a path that only embeds the
    case id would appear in server logs from earlier runs. Run-scoping the
    path means server-log corroboration can only ever match a line
    produced by this run, never a stale one.
    """
    return f"/probe/{run_id}/{case_id}"


def build_probe_command(case: MatrixCase, run_id: str) -> str:
    path = probe_path(run_id, case.case_id)
    groups = case.options.get("groups")
    tls_version = case.options.get("tls_version")
    sigalgs = case.options.get("sigalgs")

    if case.client_tool == "openssl":
        args = ["timeout 25 openssl s_client -connect",
                f"{case.host}:{case.port}",
                "-CAfile /pki/ca.crt -servername", case.host]
        if groups:
            args += ["-groups", groups]
        if sigalgs:
            args += ["-sigalgs", sigalgs]
        if tls_version == "1.3":
            args.append("-tls1_3")
        elif tls_version == "1.2":
            args.append("-tls1_2")
        request = (f"GET {path} HTTP/1.1\\r\\nHost: {case.host}"
                   f"\\r\\nConnection: close\\r\\n\\r\\n")
        if case.options.get("resume"):
            # TLS 1.3 resumption probe: the first connection saves the
            # post-handshake session ticket, the second replays it.
            # stdin is held open with sleep so the ticket (which arrives
            # after the handshake completes) is actually read before
            # s_client exits; without it -sess_out never writes the file.
            session_file = "/tmp/pqc-sess.bin"
            base = " ".join(args)
            return (f"rm -f {session_file}; "
                    f"(printf '{request}'; sleep 2) | "
                    f"{base} -sess_out {session_file} 2>&1; "
                    f"printf '{request}' | "
                    f"{base} -sess_in {session_file} 2>&1; "
                    f"echo \"exit=$?\"")
        return f"printf '{request}' | {' '.join(args)} 2>&1; echo \"exit=$?\""

    if case.client_tool == "curl":
        args = ["timeout 25 curl -sv --cacert /pki/ca.crt",
                f"https://{case.host}:{case.port}{path} -o /dev/null"]
        if groups:
            args += ["--curves", groups]
        if tls_version == "1.2":
            args.append("--tlsv1.2 --tls-max 1.2")
        return f"{' '.join(args)} 2>&1; echo \"exit=$?\""

    if case.client_tool == "ssh":
        kex = case.options.get("kex")
        args = ["timeout 25 ssh -vv -p", str(case.port),
                "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
                "-o IdentitiesOnly=yes -o BatchMode=yes"]
        if kex:
            args.append(f"-o KexAlgorithms={kex}")
        args += ["-i /pki/lab_ed25519", f"lab@{case.host}", "true"]
        return f"{' '.join(args)} 2>&1; echo \"exit=$?\""

    if case.client_tool == "go":
        args = ["timeout 25 pqc-probe -addr", f"{case.host}:{case.port}",
                "-name", case.host, "-ca /pki/ca.crt -path", path]
        if groups:
            args += ["-curves", groups]
        return f"{' '.join(args)} 2>&1; echo \"exit=$?\""

    if case.client_tool == "swanctl":
        proposal = case.options.get("ike_proposal")
        if not proposal:
            raise ValueError(f"{case.case_id}: swanctl needs options.ike_proposal")
        return f"probe-swanctl.sh {case.host} {proposal}"

    if case.client_tool == "openvpn":
        groups = case.options.get("tls_groups")
        suffix = f" {groups}" if groups else ""
        return f"probe-openvpn.sh {case.host}{suffix}"

    if case.client_tool == "rosenpass":
        scenario = case.options.get("scenario")
        suffix = f" {scenario}" if scenario else ""
        return f"probe-rosenpass.sh {case.host}{suffix}"

    if case.client_tool == "wg":
        return f"probe-wg-stock.sh {case.host}"

    raise ValueError(f"no probe builder for tool {case.client_tool}")


_PARSERS = {
    "openssl": parse_s_client,
    "curl": parse_curl_verbose,
    "ssh": parse_ssh_verbose,
    "go": parse_go_probe,
    "swanctl": parse_swanctl,
    "openvpn": parse_openvpn_log,
    "rosenpass": parse_rosenpass,
    "wg": parse_wg_stock,
}

_EXIT_LINE = re.compile(r"^exit=(\d+)\s*$", re.MULTILINE)


def _fetch_server_log(server: str, probe_path: str) -> str | None:
    """Server-side log line corroborating a probe, if the service logs it."""
    try:
        completed = subprocess.run(
            ["docker", "logs", f"lab-{server}"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in (completed.stdout + completed.stderr).splitlines():
        if probe_path in line:
            return line.strip()
    return None


_NGINX_LOG = re.compile(
    r"ssl_protocol=(?P<protocol>\S+) ssl_cipher=(?P<cipher>\S+)"
    r" ssl_curve=(?P<curve>\S+)")
_APACHE_LOG = re.compile(
    r"proto=(?P<protocol>\S+) cipher=(?P<cipher>\S+) curve=(?P<curve>\S+)")


def _server_kex(server: str, log_line: str | None) -> str | None:
    if not log_line:
        return None
    pattern = _NGINX_LOG if server == "nginx" else _APACHE_LOG
    match = pattern.search(log_line)
    if not match:
        return None
    curve = match.group("curve")
    return None if curve == "-" else curve


def parse_case_pcap(pcap_path: Path, service: str, port: int) -> dict | None:
    """Byte-count evidence from a per-case capture.

    Returns the CaptureStats dict, or None when the capture holds no
    parseable traffic (for example a client that never connected leaves
    a header-only pcap). Absence of evidence is reported as None, never
    as zeros.
    """
    try:
        stats = pcap.parse_pcap(pcap_path, server_port=port,
                                tls=(service == "tls"))
    except pcap.PcapError:
        return None
    return stats.as_dict()


def _capture_protocol(case: MatrixCase) -> str:
    """VPN probes speak UDP between peers; TLS/SSH probes are TCP."""
    return "udp" if case.service == "vpn" else "tcp"

def _target(case: MatrixCase) -> str:
    scheme = {"tls": "https", "ssh": "ssh"}.get(case.service, case.service)
    return f"{scheme}://{case.host}:{case.port}"

def run_matrix(matrix_path: Path, policies_dir: Path, reports_dir: Path,
               run_id: str, capture_enabled: bool = True) -> Path:
    """Execute every case in the matrix and write a report bundle."""
    from .matrix import load_matrix

    matrix = load_matrix(matrix_path)
    run_dir = Path(reports_dir) / run_id
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    started = datetime.now(timezone.utc)
    client_versions = resolve_client_versions(matrix)

    results: list[CaseResult] = []
    for case in matrix.cases:
        results.append(_run_case(case, policies_dir, raw_dir,
                                 client_versions, run_id,
                                 capture_enabled=capture_enabled))

    policy_files = sorted(Path(policies_dir).glob("*.json"))
    manifest = {
        "run_id": run_id,
        "schema_version": "1.0",
        "started": started.isoformat(),
        "finished": datetime.now(timezone.utc).isoformat(),
        "matrix": {"path": str(matrix_path), "name": matrix.name,
                   "sha256": sha256_file(matrix_path)},
        "policies": {path.name: sha256_file(path) for path in policy_files},
        "client_versions": {f"{client}/{tool}": version
                            for (client, tool), version
                            in sorted(client_versions.items())},
        "capture_enabled": capture_enabled,
        "captures": {result.case_id: {"path": result.pcap_path,
                                      "sha256": result.pcap_sha256}
                     for result in results if result.pcap_path},
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    from .report import build_report
    report = build_report(results, run_id=run_id)
    (run_dir / "results.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return run_dir


def _run_case(case: MatrixCase, policies_dir: Path, raw_dir: Path,
              client_versions: dict[tuple[str, str], str],
              run_id: str, capture_enabled: bool = True) -> CaseResult:
    policy = load_policy(Path(policies_dir) / f"{case.policy}.json")
    command = build_probe_command(case, run_id)
    target = _target(case)
    client_label = f"{case.client_tool} ({case.client})"
    evidence_sources = [f"raw/{case.case_id}.log", f"raw/{case.case_id}.meta.json"]

    started = datetime.now(timezone.utc)
    pcap_file = raw_dir / f"{case.case_id}.pcap"
    capture_error = None
    cap_name = capture.capture_name(run_id, case.case_id)
    if capture_enabled:
        try:
            capture.start(cap_name, f"lab-client-{case.client}", raw_dir,
                          pcap_file.name, case.port,
                          protocol=_capture_protocol(case))
        except capture.CaptureError as error:
            # A capture failure never changes a verdict; it just means
            # this case has no pcap evidence.
            capture_error = str(error)
    try:
        try:
            exit_code, output = _docker_exec(case.client, command)
        except (OSError, subprocess.TimeoutExpired) as error:
            exit_code, output = -1, f"runner failed to execute probe: {error}"
    finally:
        if capture_enabled and capture_error is None:
            # Give tcpdump a moment to drain its ring buffer, then stop
            # with SIGTERM so the pcap trailer is flushed. The sidecar
            # runs with --rm and removes itself.
            time.sleep(1)
            capture.stop(cap_name)
    finished = datetime.now(timezone.utc)

    (raw_dir / f"{case.case_id}.log").write_text(output, encoding="utf-8")
    parsed_exit = _EXIT_LINE.search(output)
    meta = {
        "case_id": case.case_id,
        "command": command,
        "client_container": f"lab-client-{case.client}",
        "docker_exec_exit_code": exit_code,
        "probe_exit_code": int(parsed_exit.group(1)) if parsed_exit else None,
        "started": started.isoformat(),
        "finished": finished.isoformat(),
    }

    path = probe_path(run_id, case.case_id)
    server_line = None
    if case.service == "tls":
        server_line = _fetch_server_log(case.server, path)
        if server_line:
            (raw_dir / f"{case.case_id}.server.log").write_text(
                server_line + "\n", encoding="utf-8")
            evidence_sources.append(f"raw/{case.case_id}.server.log")

    pcap_rel = None
    pcap_sha256 = None
    traffic_bytes = None
    if capture_enabled and capture_error is None and pcap_file.exists():
        pcap_rel = f"raw/{pcap_file.name}"
        pcap_sha256 = sha256_file(pcap_file)
        traffic_bytes = parse_case_pcap(pcap_file, case.service, case.port)
        evidence_sources.append(pcap_rel)
        meta["pcap"] = {"path": pcap_rel, "sha256": pcap_sha256,
                        "parsed": traffic_bytes is not None}
    if capture_error:
        meta["capture_error"] = capture_error
    (raw_dir / f"{case.case_id}.meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    parsed = _PARSERS[case.client_tool](output)
    if parsed.classification == "error":
        return CaseResult(
            case_id=case.case_id, target=target, service=case.service,
            client=client_label,
            client_version=client_versions[(case.client, case.client_tool)],
            policy=policy.name, policy_version=policy.policy_version,
            expected=case.expected, observed="error",
            key_exchange=None, authentication=None, protocol=None,
            cipher=None, status="INCONCLUSIVE",
            reason=f"probe failed or output unrecognised: {parsed.detail}",
            evidence_sources=evidence_sources,
            pcap_path=pcap_rel, pcap_sha256=pcap_sha256,
            traffic_bytes=traffic_bytes)

    observation = Observation(
        connection=parsed.classification,
        key_exchange=parsed.key_exchange,
        authentication=parsed.authentication,
        protocol=parsed.protocol,
        cipher=parsed.cipher,
        alert=parsed.alert,
        resumed=parsed.resumed)
    evaluation = evaluate(
        policy, observation, case.expected, case.expected_alert,
        require_resumption=bool(case.options.get("require_resumption")))

    status = evaluation.status
    reason = evaluation.reason

    server_kex = _server_kex(case.server, server_line)
    if (server_kex and parsed.key_exchange
            and server_kex != parsed.key_exchange):
        status = "INCONCLUSIVE"
        reason = (f"client and server evidence disagree: client observed "
                  f"{parsed.key_exchange}, server logged {server_kex}")

    if server_kex:
        reason = f"{reason} (server log corroborates kex {server_kex})"

    return CaseResult(
        case_id=case.case_id, target=target, service=case.service,
        client=client_label,
        client_version=client_versions[(case.client, case.client_tool)],
        policy=policy.name, policy_version=policy.policy_version,
        expected=case.expected, observed=parsed.classification,
        key_exchange=parsed.key_exchange,
        authentication=parsed.authentication,
        protocol=parsed.protocol, cipher=parsed.cipher,
        status=status, reason=reason,
        evidence_sources=evidence_sources,
        pcap_path=pcap_rel, pcap_sha256=pcap_sha256,
        traffic_bytes=traffic_bytes, resumed=parsed.resumed)


def run_case_summary(results: list[CaseResult]) -> dict[str, str]:
    return {result.case_id: result.status for result in results}
