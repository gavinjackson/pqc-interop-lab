"""Probe parsers are written against genuine captured client output.

Fixtures under tests/fixtures/ are real transcripts recorded from the lab
containers (see evidence/spike/). Parsers must report only what the bytes
say: fields not present in the transcript must come back as None.
"""

from pathlib import Path
import unittest

from pqc_check.probes import (
    parse_curl_verbose,
    parse_go_probe,
    parse_s_client,
    parse_ssh_verbose,
)

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    return (FIXTURES / name).read_text(encoding="utf-8", errors="replace")


class SClientParseTests(unittest.TestCase):
    def test_hybrid_success_reports_group_cipher_protocol(self):
        result = parse_s_client(load("s_client_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519MLKEM768", result.key_exchange)
        self.assertEqual("TLS_AES_256_GCM_SHA384", result.cipher)
        self.assertEqual("TLSv1.3", result.protocol)

    def test_classical_offer_against_hybrid_only_server_is_rejected(self):
        result = parse_s_client(load("s_client_classical_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertIsNone(result.key_exchange)
        self.assertIsNone(result.cipher)

    def test_legacy_client_reports_temp_key_not_tls13_group(self):
        result = parse_s_client(load("s_client_legacy_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519", result.key_exchange)
        self.assertEqual("TLSv1.3", result.protocol)

    def test_classical_only_success_reports_peer_temp_key(self):
        # OpenSSL 3.5 prints "Peer Temp Key: X25519, 253 bits" when the
        # connection used a classical group (captured from nginx 9446).
        result = parse_s_client(load("s_client_classical_only_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519", result.key_exchange)
        self.assertEqual("TLSv1.3", result.protocol)

    def test_unreachable_target_is_error_not_rejected(self):
        result = parse_s_client(
            "Connecting to 10.255.255.1\n"
            "connect:errno=110\n"
            "exit=1\n"
        )
        self.assertEqual("error", result.classification)


class SClientResumptionTests(unittest.TestCase):
    """Two-connection (-sess_out/-sess_in) transcripts recorded from the
    lab containers. The resumed connection's own evidence is decisive."""

    def test_resumed_hybrid_session_reports_reuse_and_final_group(self):
        result = parse_s_client(load("s_client_resumption_hybrid.txt"))
        self.assertEqual("success", result.classification)
        self.assertTrue(result.resumed)
        self.assertEqual("X25519MLKEM768", result.key_exchange)
        self.assertEqual("TLSv1.3", result.protocol)
        self.assertEqual("TLS_AES_256_GCM_SHA384", result.cipher)

    def test_resumed_classical_session_reports_final_temp_key(self):
        result = parse_s_client(load("s_client_resumption_classical.txt"))
        self.assertEqual("success", result.classification)
        self.assertTrue(result.resumed)
        self.assertEqual("X25519", result.key_exchange)
        self.assertEqual("TLSv1.3", result.protocol)

    def test_server_ignoring_ticket_reports_not_resumed(self):
        # Genuine transcript: ticket minted by apache:10443, presented to
        # nginx:9443, which correctly falls back to a full handshake.
        result = parse_s_client(load("s_client_resumption_not_reused.txt"))
        self.assertEqual("success", result.classification)
        self.assertFalse(result.resumed)

    def test_single_connection_probe_has_no_resumption_evidence(self):
        result = parse_s_client(load("s_client_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertIsNone(result.resumed)


class CurlParseTests(unittest.TestCase):
    def test_success_reports_group_from_verbose_line(self):
        result = parse_curl_verbose(load("curl_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519MLKEM768", result.key_exchange)
        self.assertEqual("TLS_AES_256_GCM_SHA384", result.cipher)
        self.assertEqual("TLSv1.3", result.protocol)

    def test_handshake_alert_is_rejected(self):
        result = parse_curl_verbose(load("curl_group_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertIsNone(result.key_exchange)


class SshParseTests(unittest.TestCase):
    def test_success_reports_kex_hostkey_cipher(self):
        result = parse_ssh_verbose(load("ssh_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("mlkem768x25519-sha256", result.key_exchange)
        self.assertEqual("ssh-ed25519", result.authentication)
        self.assertEqual("chacha20-poly1305@openssh.com", result.cipher)
        self.assertEqual("SSH-2.0", result.protocol)

    def test_no_common_kex_is_rejected(self):
        result = parse_ssh_verbose(load("ssh_no_common_kex_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertIsNone(result.key_exchange)


if __name__ == "__main__":
    unittest.main()

class AlertExtractionTests(unittest.TestCase):
    """Alert values come only from genuine transcripts in evidence/spike/."""

    def test_s_client_handshake_failure_alert(self):
        result = parse_s_client(load("s_client_classical_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)

    def test_s_client_protocol_version_alert(self):
        result = parse_s_client(load("s_client_protocol_version_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("protocol_version", result.alert)

    def test_s_client_apache_handshake_failure_alert(self):
        result = parse_s_client(load("s_client_apache_classical_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)

    def test_s_client_tcp_close_without_alert(self):
        result = parse_s_client(load("s_client_tcp_close_no_alert.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("tcp_close", result.alert)

    def test_success_transcript_has_no_alert(self):
        result = parse_s_client(load("s_client_hybrid_success.txt"))
        self.assertIsNone(result.alert)

    def test_curl_rejection_reports_handshake_failure_alert(self):
        result = parse_curl_verbose(load("curl_group_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)

    def test_ssh_rejection_has_no_tls_alert(self):
        result = parse_ssh_verbose(load("ssh_no_common_kex_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertIsNone(result.alert)


class MldsaAuthenticationTests(unittest.TestCase):
    """ML-DSA fixtures are genuine spike transcripts (evidence/spike/mldsa/)."""

    def test_rsa_classical_auth_reports_peer_signature_type(self):
        # TLS-level authentication is the leaf key's signature, reported by
        # s_client as "Peer signature type"; the certificate "Signature
        # Algorithm" line is the issuer's signature over the cert.
        result = parse_s_client(load("s_client_hybrid_success.txt"))
        self.assertEqual("rsa_pss_rsae_sha256", result.authentication)

    def test_pure_mldsa65_success_reports_mldsa65(self):
        result = parse_s_client(load("s_client_mldsa65_pure_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("ML-DSA-65", result.authentication)
        self.assertEqual("X25519MLKEM768", result.key_exchange)

    def test_mixed_chain_still_reports_mldsa65(self):
        # Leaf signed by an RSA root: cert sigalg is sha256WithRSAEncryption,
        # but TLS authentication is the ML-DSA-65 leaf signature.
        result = parse_s_client(load("s_client_mldsa65_mixed_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("ML-DSA-65", result.authentication)

    def test_pure_mldsa44_success(self):
        result = parse_s_client(load("s_client_mldsa44_pure_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("ML-DSA-44", result.authentication)

    def test_pure_mldsa87_success(self):
        result = parse_s_client(load("s_client_mldsa87_pure_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("ML-DSA-87", result.authentication)

    def test_classical_sigalgs_rejection_reports_handshake_failure(self):
        result = parse_s_client(
            load("s_client_mldsa65_classical_sigalgs_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)
        self.assertIsNone(result.authentication)

    def test_legacy_sslv3_alert_line_is_parsed(self):
        # OpenSSL 3.0 prints "sslv3 alert handshake failure" for the same
        # alert 40 the 3.5 client prints as "ssl/tls alert".
        result = parse_s_client(
            load("s_client_mldsa65_pure_legacy_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)


class GoProbeTests(unittest.TestCase):
    """Go client (crypto/tls) transcripts recorded from the lab spike.

    Evidence-first note: Go exposes the peer leaf certificate's signature
    algorithm but NOT the handshake (CertificateVerify) signature scheme,
    so authentication is always None for the Go client. Policies for Go
    cases must not constrain authentication.
    """

    def test_default_hybrid_success(self):
        result = parse_go_probe(load("go_default_hybrid_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("TLSv1.3", result.protocol)
        self.assertEqual("TLS_CHACHA20_POLY1305_SHA256", result.cipher)
        self.assertEqual("X25519MLKEM768", result.key_exchange)
        self.assertIsNone(result.authentication)
        self.assertIsNone(result.alert)

    def test_classical_only_success(self):
        result = parse_go_probe(load("go_classical_only_success.txt"))
        self.assertEqual("success", result.classification)
        self.assertEqual("X25519", result.key_exchange)
        self.assertEqual("TLSv1.3", result.protocol)

    def test_pure_mlkem1024_listener_rejection(self):
        result = parse_go_probe(load("go_pure_mlkem1024_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)
        self.assertIsNone(result.key_exchange)

    def test_mldsa65_listener_rejection(self):
        result = parse_go_probe(load("go_mldsa65_pure_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)

    def test_forced_x25519_against_hybrid_required_rejection(self):
        result = parse_go_probe(
            load("go_forced_x25519_on_hybrid_required_rejected.txt"))
        self.assertEqual("rejected", result.classification)
        self.assertEqual("handshake_failure", result.alert)

    def test_unrecognised_output_is_error(self):
        result = parse_go_probe("panic: something entirely unexpected\n")
        self.assertEqual("error", result.classification)
