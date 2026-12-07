"""VPN probe parsers, written against genuine spike transcripts.

Fixtures vpn_*.txt are verbatim copies of the Phase 3 spike evidence files
under evidence/spike/ (vpn-ipsec, vpn-openvpn, vpn-wireguard). Parsers must
report only what the bytes say: fields not present in the transcript come
back as None, unrecognised output classifies as "error", and stock WireGuard
without a PQ mechanism classifies as "unsupported" (the evaluator turns that
into UNSUPPORTED, not FAIL).
"""

from pathlib import Path
import unittest

from pqc_check.probes import (
    parse_openvpn_log,
    parse_rosenpass,
    parse_swanctl,
    parse_wg_stock,
)

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    return (FIXTURES / name).read_text(encoding="utf-8", errors="replace")


class SwanctlParseTests(unittest.TestCase):
    def test_hybrid_success_reports_mlkem768_proposal(self):
        result = parse_swanctl(load("vpn_swanctl_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519MLKEM768", result.key_exchange)
        self.assertEqual("IKEv2", result.protocol)
        self.assertEqual(
            "AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256", result.cipher
        )
        self.assertEqual("RSA_EMSA_PKCS1_SHA2_256", result.authentication)
        self.assertIn("ESP:AES_GCM_16-128", result.detail)

    def test_no_proposal_chosen_is_rejected_with_alert(self):
        result = parse_swanctl(load("vpn_swanctl_no_proposal_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("no_proposal_chosen", result.alert)
        self.assertIsNone(result.key_exchange)
        self.assertIsNone(result.cipher)

    def test_classical_proposal_maps_to_x25519(self):
        text = (
            "net: #1, ESTABLISHED, IKEv2, abc123_i* def456_r\n"
            "  local  'cl.lab' @ 172.20.0.3[4500]\n"
            "  remote 'gw.lab' @ 172.20.0.2[4500]\n"
            "  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/CURVE_25519\n"
            "  established 3s ago, rekeying in 14000s\n"
        )
        result = parse_swanctl(text)
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519", result.key_exchange)

    def test_unrecognised_output_is_error_not_rejected(self):
        result = parse_swanctl("connecting to 'unix:///var/run/charon.vici' failed\n")
        self.assertEqual("error", result.classification)


class OpenvpnParseTests(unittest.TestCase):
    def test_default_negotiates_hybrid_group(self):
        result = parse_openvpn_log(load("vpn_openvpn_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519MLKEM768", result.key_exchange)
        self.assertEqual("TLS_AES_256_GCM_SHA384", result.cipher)
        self.assertEqual("TLSv1.3", result.protocol)
        self.assertEqual("RSA-SHA256", result.authentication)

    def test_classical_downgrade_reports_x25519(self):
        # Server pinned Groups=X25519 via OPENSSL_CONF; OpenVPN 2.7 prints
        # "key agreement: x25519" (lowercase) - normalised to X25519.
        result = parse_openvpn_log(load("vpn_openvpn_classical_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519", result.key_exchange)

    def test_handshake_failure_alert_is_rejected(self):
        result = parse_openvpn_log(
            load("vpn_openvpn_handshake_failure_rejected.txt")
        )
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)
        self.assertIsNone(result.key_exchange)

    def test_unrecognised_output_is_error(self):
        result = parse_openvpn_log("DEPRECATED OPTION: --persist-key\n")
        self.assertEqual("error", result.classification)

    def test_ping_stats_parsed_numerically_not_by_substring(self):
        # "100% packet loss" contains the substring "0% packet loss"; the
        # parser must read the counts, not match the substring.
        result = parse_openvpn_log(
            load("vpn_openvpn_handshake_failure_rejected.txt")
        )
        self.assertIn("0/1", result.detail)


class RosenpassParseTests(unittest.TestCase):
    def test_installed_pq_psk_with_handshake_is_success(self):
        result = parse_rosenpass(load("vpn_wg_rosenpass_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("rosenpass-pqsk", result.key_exchange)

    def test_missing_peer_line_is_rejected_psk_not_installed(self):
        result = parse_rosenpass(load("vpn_wg_no_psk_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("psk_not_installed", result.alert)

    def test_installed_psk_without_handshake_is_rejected(self):
        text = (
            "privkey\tpubkey\t10000\toff\n"
            "peerkey\tcHBlcnNoYXJlZA==\t172.20.0.5:10000\t10.10.0.0/24\t0\t0\t0\toff\n"
        )
        result = parse_rosenpass(text)
        self.assertEqual("rejected", result.classification)
        self.assertEqual("no_handshake", result.alert)

    def test_unrecognised_output_is_error(self):
        result = parse_rosenpass("rp: command not found\n")
        self.assertEqual("error", result.classification)


class WgStockParseTests(unittest.TestCase):
    def test_stock_wireguard_classical_tunnel_is_unsupported(self):
        # Stock WireGuard has no PQ mechanism: a working tunnel with
        # preshared-key "(none)" is UNSUPPORTED evidence, never a FAIL.
        result = parse_wg_stock(load("vpn_wg_stock_unsupported.txt"))
        self.assertEqual("unsupported", result.classification)
        self.assertIn("(none)", result.detail)

    def test_unrecognised_output_is_error(self):
        result = parse_wg_stock("wg: command not found\n")
        self.assertEqual("error", result.classification)


if __name__ == "__main__":
    unittest.main()
