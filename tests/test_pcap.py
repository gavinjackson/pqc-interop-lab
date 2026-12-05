"""Tests for the pcap byte-count parser.

All expected numbers are ground truth derived with host tcpdump 4.99.6
from genuine lab captures; see evidence/spike/pcap/ground-truth.txt.
The .pcap fixtures are verbatim copies of those captures.
"""

import struct
import tempfile
import unittest
from pathlib import Path

from pqc_check import pcap

FIXTURES = Path(__file__).parent / "fixtures"


class TlsSuccessTests(unittest.TestCase):
    def setUp(self):
        self.stats = pcap.parse_pcap(
            FIXTURES / "tls-success-hybrid-u2604.pcap", server_port=9443)

    def test_packet_count(self):
        self.assertEqual(self.stats.packets, 15)

    def test_payload_totals(self):
        self.assertEqual(self.stats.client_to_server.total, 1651)
        self.assertEqual(self.stats.server_to_client.total, 3556)

    def test_wire_visible_handshake_bytes(self):
        # ClientHello 16 03 01 06 06 (1547) + compat CCS 14 03 03 00 01 01 (6)
        self.assertEqual(self.stats.client_to_server.handshake, 1553)
        # ServerHello 16 03 03 04 ba (1215) + CCS (6)
        self.assertEqual(self.stats.server_to_client.handshake, 1221)

    def test_encrypted_records_count_as_application_data(self):
        self.assertEqual(self.stats.client_to_server.application_data, 98)
        self.assertEqual(self.stats.server_to_client.application_data, 2335)

    def test_no_alerts_on_success(self):
        self.assertEqual(self.stats.client_to_server.alert, 0)
        self.assertEqual(self.stats.server_to_client.alert, 0)


class TlsRejectionTests(unittest.TestCase):
    def setUp(self):
        self.stats = pcap.parse_pcap(
            FIXTURES / "tls-rejected-handshake-failure-u2604.pcap",
            server_port=9444)

    def test_packet_count(self):
        self.assertEqual(self.stats.packets, 10)

    def test_client_hello_is_the_only_client_payload(self):
        self.assertEqual(self.stats.client_to_server.total, 313)
        self.assertEqual(self.stats.client_to_server.handshake, 313)
        self.assertEqual(self.stats.client_to_server.application_data, 0)

    def test_alert_bytes_on_the_wire(self):
        # 15 03 03 00 02 02 28: alert record, fatal handshake_failure (40)
        self.assertEqual(self.stats.server_to_client.total, 7)
        self.assertEqual(self.stats.server_to_client.alert, 7)
        self.assertEqual(self.stats.server_to_client.handshake, 0)


class SshTests(unittest.TestCase):
    def setUp(self):
        self.stats = pcap.parse_pcap(
            FIXTURES / "ssh-mlkem-success-u2604.pcap",
            server_port=2222, tls=False)

    def test_packet_count_and_totals(self):
        self.assertEqual(self.stats.packets, 23)
        self.assertEqual(self.stats.client_to_server.total, 3030)
        self.assertEqual(self.stats.server_to_client.total, 2962)

    def test_tls_fields_are_none_for_ssh(self):
        self.assertIsNone(self.stats.client_to_server.handshake)
        self.assertIsNone(self.stats.client_to_server.alert)
        self.assertIsNone(self.stats.client_to_server.application_data)
        self.assertIsNone(self.stats.server_to_client.handshake)


class MalformedPcapTests(unittest.TestCase):
    def _write(self, data: bytes) -> Path:
        handle = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        handle.write(data)
        handle.close()
        return Path(handle.name)

    def test_bad_magic_rejected(self):
        path = self._write(b"not a pcap file at all........")
        with self.assertRaises(pcap.PcapError):
            pcap.parse_pcap(path, server_port=443)

    def test_unsupported_linktype_rejected(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 999)
        path = self._write(header)
        with self.assertRaises(pcap.PcapError):
            pcap.parse_pcap(path, server_port=443)

    def test_truncated_packet_record_rejected(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276)
        path = self._write(header + b"\x00" * 8)
        with self.assertRaises(pcap.PcapError):
            pcap.parse_pcap(path, server_port=443)

    def test_unparseable_stream_yields_none_tls_fields(self):
        # Genuine framing (SLL2/IPv4/TCP) but payloads that are not TLS:
        # totals are still evidence; per-record fields must not be claimed.
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276)

        def packet(src_port, dst_port, payload):
            tcp_header = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0,
                                     5 << 4, 0x18, 65535, 0, 0)
            ip_total = 20 + len(tcp_header) + len(payload)
            ip_header = struct.pack("!BBHHHBBHII", 0x45, 0, ip_total, 1, 0,
                                    64, 6, 0, 0x0A000001, 0x0A000002)
            frame = struct.pack("!HHIHBB", 0x0800, 0, 1, 1, 4, 0) + b"\x00" * 8
            data = frame + ip_header + tcp_header + payload
            return struct.pack("<IIII", 0, 0, len(data), len(data)) + data

        path = self._write(
            header
            + packet(11111, 443, b"SSH-2.0-fake\r\n")
            + packet(443, 11111, b"SSH-2.0-listener\r\n"))
        stats = pcap.parse_pcap(path, server_port=443)
        self.assertEqual(stats.packets, 2)
        self.assertEqual(stats.client_to_server.total, len(b"SSH-2.0-fake\r\n"))
        self.assertEqual(stats.server_to_client.total, len(b"SSH-2.0-listener\r\n"))
        self.assertIsNone(stats.client_to_server.handshake)
        self.assertIsNone(stats.client_to_server.alert)


if __name__ == "__main__":
    unittest.main()
