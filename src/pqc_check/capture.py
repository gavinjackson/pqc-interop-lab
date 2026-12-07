"""Per-case packet capture via a privileged sidecar container.

Capture hygiene (Phase 2): NET_RAW/NET_ADMIN are granted to the capture
container only, at `docker run` time - no lab service carries them. Each
matrix case gets its own short-lived sidecar joined to the client
container's network namespace (`--network container:lab-client-<client>`)
with a tcpdump port filter, so the pcap contains only that case's
traffic. The sidecar is started immediately before the probe and stopped
with SIGTERM (so tcpdump flushes) immediately after; `--rm` removes it.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

CAPTURE_IMAGE = "pqc-interop-lab-capture"
STOP_GRACE_SECONDS = 5
READY_TIMEOUT_SECONDS = 5.0
CONTAINER_CAPTURE_DIR = "/capture"


class CaptureError(Exception):
    """The capture sidecar could not be started or produced no pcap."""


_PROTOCOLS = ("tcp", "udp")


def capture_name(run_id: str, case_id: str) -> str:
    return f"lab-capture-{run_id}-{case_id}"


def start_command(name: str, client_container: str, host_dir: str,
                  pcap_name: str, port: int,
                  protocol: str = "tcp") -> list[str]:
    if protocol not in _PROTOCOLS:
        raise ValueError(f"protocol must be one of {_PROTOCOLS}, "
                         f"got {protocol!r}")
    return [
        "docker", "run", "-d", "--rm",
        "--name", name,
        "--network", f"container:{client_container}",
        "--cap-add", "NET_RAW",
        "--cap-add", "NET_ADMIN",
        "-v", f"{host_dir}:{CONTAINER_CAPTURE_DIR}",
        CAPTURE_IMAGE,
        "-i", "any", "-nn", "-s0",
        "-w", f"{CONTAINER_CAPTURE_DIR}/{pcap_name}",
        f"{protocol} and port {port}",
    ]


def stop_command(name: str) -> list[str]:
    return ["docker", "stop", "-t", str(STOP_GRACE_SECONDS), name]


def sha256_file(path) -> str:
    from pqc_check.pcap import sha256_file as _sha256
    return _sha256(path)


def start(name: str, client_container: str, host_dir: Path,
          pcap_name: str, port: int, protocol: str = "tcp") -> Path:
    """Start the sidecar and wait until its pcap exists; return its path."""
    argv = start_command(name, client_container, str(host_dir.resolve()),
                         pcap_name, port, protocol)
    proc = subprocess.run(argv, capture_output=True, text=True)
    if proc.returncode != 0:
        raise CaptureError(f"capture start failed: {proc.stderr.strip()}")
    pcap_path = host_dir / pcap_name
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while not pcap_path.exists():
        if time.monotonic() > deadline:
            stop(name)
            raise CaptureError(f"capture pcap did not appear: {pcap_path}")
        time.sleep(0.1)
    return pcap_path


def stop(name: str) -> None:
    subprocess.run(stop_command(name), capture_output=True, text=True)
