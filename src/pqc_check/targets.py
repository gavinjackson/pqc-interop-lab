"""Strict target parsing and external-target acknowledgement."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


class TargetError(ValueError):
    """Raised for an invalid or unauthorised target."""


@dataclass(frozen=True)
class Target:
    service: str
    host: str
    port: int
    external: bool

    @property
    def url(self) -> str:
        scheme = "ssh" if self.service == "ssh" else "https"
        return f"{scheme}://{self.host}:{self.port}"


def _is_local_fixture(host: str) -> bool:
    if host in {"localhost", "nginx", "apache", "sshd"} or host.endswith(".lab"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_target(value: str, allow_external: bool = False) -> Target:
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise TargetError(f"invalid target: {error}") from error
    schemes = {"ssh": ("ssh", 22), "https": ("tls", 443)}
    if parsed.scheme not in schemes:
        raise TargetError("scheme must be ssh or https")
    if parsed.username is not None or parsed.password is not None:
        raise TargetError("embedded credentials are not permitted")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise TargetError("target path, query, and fragment are not permitted")
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise TargetError(f"invalid target: {error}") from error
    if not host:
        raise TargetError("target host is required")
    service, default_port = schemes[parsed.scheme]
    external = not _is_local_fixture(host)
    if external and not allow_external:
        raise TargetError("external target requires explicit --allow-external")
    return Target(service, host, port or default_port, external)
