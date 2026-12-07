"""Parse per-case tcpdump captures into byte counts.

Evidence-first rules:
  * totals count every TCP payload byte observed on the wire (including
    any retransmissions) - that is what was actually sent;
  * per-record TLS fields are populated only when the reassembled stream
    walks cleanly as TLS records end to end. If the walk fails (gaps,
    non-TLS payload, truncation) the TLS fields come back None rather
    than a partial number, because a partial record walk is not evidence
    of anything;
  * TLS 1.3 encrypts everything after the ServerHello, so only
    plaintext records (ClientHello, ServerHello, CCS, plaintext alerts)
    are visible as their true content type. Encrypted traffic shows on
    the wire as application_data (23) and is counted as such.

Supported framing: pcap classic format, linktype LINUX_SLL2 (276,
libpcap >= 1.10 `-i any` default) and LINUX_SLL (113), IPv4 + TCP.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

PCAP_MAGIC = 0xA1B2C3D4
PCAP_MAGIC_SWAPPED = 0xD4C3B2A1
LINKTYPE_SLL2 = 276
LINKTYPE_SLL = 113
IPPROTO_TCP = 6
IPPROTO_UDP = 17

_PROTOCOLS = {"tcp": IPPROTO_TCP, "udp": IPPROTO_UDP}

TLS_CHANGE_CIPHER_SPEC = 20
TLS_ALERT = 21
TLS_HANDSHAKE = 22
TLS_APPLICATION_DATA = 23

# SLL2: protocol(2) reserved(2) if_index(4) hatype(2) pkttype(1) halen(1) addr(8)
SLL2_HEADER_LEN = 20
# SLL: pkttype(2) hatype(2) halen(2) addr(8) protocol(2)
SLL_HEADER_LEN = 16


class PcapError(Exception):
    """The capture could not be parsed as the expected framing."""


@dataclass(frozen=True)
class FlowBytes:
    """Byte counts for one direction of one TCP flow."""

    total: int
    handshake: int | None
    alert: int | None
    application_data: int | None

    def as_dict(self) -> dict:
        return {
            "total": self.total,
            "handshake": self.handshake,
            "alert": self.alert,
            "application_data": self.application_data,
        }


@dataclass(frozen=True)
class CaptureStats:
    packets: int
    client_to_server: FlowBytes
    server_to_client: FlowBytes

    def as_dict(self) -> dict:
        return {
            "packets": self.packets,
            "client_to_server": self.client_to_server.as_dict(),
            "server_to_client": self.server_to_client.as_dict(),
        }


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class _Packet:
    src_port: int
    dst_port: int
    seq: int
    payload: bytes


def _read_packets(path, server_port: int,
                  ip_proto: int = IPPROTO_TCP) -> list[_Packet]:
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) < 24:
        raise PcapError(f"{path}: file too short for a pcap header")
    (magic,) = struct.unpack("<I", data[:4])
    if magic == PCAP_MAGIC:
        endian = "<"
    elif magic == PCAP_MAGIC_SWAPPED:
        endian = ">"
    else:
        raise PcapError(f"{path}: not a classic pcap (bad magic)")
    _, _, _, _, _, linktype = struct.unpack(endian + "HHiIII", data[4:24])
    if linktype == LINKTYPE_SLL2:
        link_len = SLL2_HEADER_LEN
    elif linktype == LINKTYPE_SLL:
        link_len = SLL_HEADER_LEN
    else:
        raise PcapError(f"{path}: unsupported linktype {linktype} "
                        "(expected LINUX_SLL2 276 or LINUX_SLL 113)")

    packets: list[_Packet] = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise PcapError(f"{path}: truncated packet record header")
        _, _, incl_len, _ = struct.unpack(endian + "IIII",
                                          data[offset:offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            raise PcapError(f"{path}: truncated packet data")
        frame = data[offset:offset + incl_len]
        offset += incl_len
        parsed = _parse_frame(frame, link_len, server_port, ip_proto)
        if parsed is not None:
            packets.append(parsed)
    return packets


def _parse_frame(frame: bytes, link_len: int, server_port: int,
                 ip_proto: int = IPPROTO_TCP) -> _Packet | None:
    if len(frame) < link_len + 20:
        return None
    ip = frame[link_len:]
    if ip[0] >> 4 != 4:
        return None  # IPv6 or other; the lab is IPv4
    ihl = (ip[0] & 0x0F) * 4
    # Transport-header minimum: 20 bytes TCP, 8 bytes UDP.
    transport_min = 20 if ip_proto == IPPROTO_TCP else 8
    if len(ip) < ihl + transport_min or ip[9] != ip_proto:
        return None
    total_len = struct.unpack("!H", ip[2:4])[0]
    if ip_proto == IPPROTO_TCP:
        src_port, dst_port, seq = struct.unpack("!HHI", ip[ihl:ihl + 8])
        data_offset = (ip[ihl + 12] >> 4) * 4
        payload = ip[ihl + data_offset:total_len]
    else:
        # UDP: ports + length + checksum, then payload. No sequence
        # numbers; there is no stream to reassemble.
        src_port, dst_port = struct.unpack("!HH", ip[ihl:ihl + 4])
        seq = 0
        payload = ip[ihl + 8:total_len]
    if server_port not in (src_port, dst_port):
        return None
    return _Packet(src_port=src_port, dst_port=dst_port, seq=seq,
                   payload=payload)


def _reassemble(packets: list[_Packet], direction_src_port: int) -> bytes:
    """Reassemble one direction's stream, deduplicating retransmissions.

    Payload bytes are counted per packet (wire truth); the stream for the
    record walk keeps each sequence span once.
    """
    segments = sorted((p.seq, p.payload) for p in packets
                      if p.src_port == direction_src_port and p.payload)
    if not segments:
        return b""
    stream = bytearray()
    base = segments[0][0]
    covered = base
    for seq, payload in segments:
        if seq + len(payload) <= covered:
            continue  # wholly a retransmission
        if seq < covered:
            payload = payload[covered - seq:]
            seq = covered
        gap = seq - covered
        if gap > 0:
            stream.extend(b"\x00" * gap)  # missing data: the walk will fail
        stream.extend(payload)
        covered = seq + len(payload)
    return bytes(stream)


def _walk_tls_records(stream: bytes) -> dict[str, int] | None:
    """Walk the stream as TLS records; None if it does not parse cleanly."""
    counts = {"handshake": 0, "alert": 0, "application_data": 0}
    offset = 0
    while offset < len(stream):
        if offset + 5 > len(stream):
            return None
        content_type = stream[offset]
        record_len = struct.unpack("!H", stream[offset + 3:offset + 5])[0]
        if content_type not in (TLS_CHANGE_CIPHER_SPEC, TLS_ALERT,
                                TLS_HANDSHAKE, TLS_APPLICATION_DATA):
            return None
        if offset + 5 + record_len > len(stream):
            return None
        size = 5 + record_len
        if content_type == TLS_ALERT:
            counts["alert"] += size
        elif content_type == TLS_APPLICATION_DATA:
            counts["application_data"] += size
        else:
            # handshake plus CCS: both are part of the handshake on the wire
            counts["handshake"] += size
        offset += size
    return counts


def parse_pcap(path, server_port: int, tls: bool = True,
               protocol: str = "tcp") -> CaptureStats:
    """Parse a capture of one flow against server_port into byte counts.

    protocol is "tcp" or "udp". UDP (IKE/OpenVPN/WireGuard) has no stream
    to reassemble, so tls is forced off: totals are wire truth, per-record
    TLS fields stay None. ESP (IP protocol 50) is out of scope - the VPN
    evidence ports are UDP 500/4500, 1194 and 10000.
    """
    if protocol not in _PROTOCOLS:
        raise ValueError(f"protocol must be one of {sorted(_PROTOCOLS)}, "
                         f"got {protocol!r}")
    ip_proto = _PROTOCOLS[protocol]
    if protocol != "tcp":
        tls = False
    packets = _read_packets(path, server_port, ip_proto)
    if not packets:
        raise PcapError(f"{path}: no {protocol} packets for port "
                        f"{server_port}")
    server_ports = {p.src_port for p in packets if p.src_port == server_port}
    if not server_ports:
        raise PcapError(f"{path}: no packets from server port {server_port}")

    def flow(from_server: bool) -> FlowBytes:
        selected = [p for p in packets
                    if (p.src_port == server_port) == from_server]
        total = sum(len(p.payload) for p in selected)
        if not tls or total == 0:
            # SSH carries no TLS framing; an empty direction has no TLS
            # records to observe. Claiming per-record fields would be
            # inference, not evidence.
            return FlowBytes(total=total, handshake=None, alert=None,
                             application_data=None)
        src_port = server_port if from_server else next(
            p.src_port for p in selected if p.src_port != server_port)
        counts = _walk_tls_records(_reassemble(packets, src_port))
        if counts is None:
            return FlowBytes(total=total, handshake=None, alert=None,
                             application_data=None)
        return FlowBytes(total=total, handshake=counts["handshake"],
                         alert=counts["alert"],
                         application_data=counts["application_data"])

    return CaptureStats(packets=len(packets),
                        client_to_server=flow(from_server=False),
                        server_to_client=flow(from_server=True))
