"""Runner probe-path tests: probe paths must be run-scoped.

Regression guard (found in independent verification): probe paths were
/probe-<case_id>, identical across runs, while lab containers persist
between runs. Server-log corroboration therefore could bind to a stale
log line from an earlier run and mask a regression. Probe paths must
embed the run id: /probe/<run_id>/<case_id>.
"""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqc_check.matrix import MatrixCase
from pqc_check.runner import build_probe_command, parse_case_pcap, probe_path

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _case(**overrides) -> MatrixCase:
    fields = dict(
        case_id="tls-nginx-default-hybrid-u2604",
        service="tls",
        client="u2604",
        client_tool="openssl",
        server="nginx",
        host="nginx",
        port=9443,
        profile="default",
        policy="hybrid-required-tls",
        expected="success",
        options={},
    )
    fields.update(overrides)
    return MatrixCase(**fields)


class ProbePathTests(unittest.TestCase):

    def test_probe_path_is_run_scoped(self):
        self.assertEqual("/probe/run-A/case-x", probe_path("run-A", "case-x"))

    def test_probe_path_differs_between_runs(self):
        self.assertNotEqual(probe_path("run-A", "case-x"),
                            probe_path("run-B", "case-x"))

    def test_s_client_command_embeds_run_scoped_path(self):
        command = build_probe_command(_case(), run_id="run-20990101T000000Z")
        self.assertIn("/probe/run-20990101T000000Z/tls-nginx-default-hybrid-u2604",
                      command)

    def test_sigalgs_option_adds_flag(self):
        # Classical-only sigalgs offer, used by the ML-DSA rejection cases.
        command = build_probe_command(
            _case(options={"sigalgs": "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256"}),
            run_id="run-A")
        self.assertIn("-sigalgs rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256",
                      command)

    def test_no_sigalgs_option_omits_flag(self):
        command = build_probe_command(_case(), run_id="run-A")
        self.assertNotIn("-sigalgs", command)

    def test_curl_command_embeds_run_scoped_path(self):
        command = build_probe_command(_case(client_tool="curl"),
                                      run_id="run-20990101T000000Z")
        self.assertIn("/probe/run-20990101T000000Z/tls-nginx-default-hybrid-u2604",
                      command)

    def test_same_case_different_runs_produce_different_commands(self):
        first = build_probe_command(_case(), run_id="run-A")
        second = build_probe_command(_case(), run_id="run-B")
        self.assertNotEqual(first, second)


class CasePcapTests(unittest.TestCase):
    """parse_case_pcap turns a per-case capture into report evidence."""

    def test_tls_fixture_yields_byte_counts(self):
        traffic = parse_case_pcap(
            FIXTURES / "tls-success-hybrid-u2604.pcap", "tls", 9443)
        self.assertIsNotNone(traffic)
        self.assertEqual(traffic["packets"], 15)
        self.assertEqual(traffic["client_to_server"]["total"], 1651)
        self.assertEqual(traffic["server_to_client"]["total"], 3556)
        self.assertEqual(traffic["server_to_client"]["handshake"], 1221)

    def test_ssh_fixture_has_no_tls_record_fields(self):
        traffic = parse_case_pcap(
            FIXTURES / "ssh-mlkem-success-u2604.pcap", "ssh", 2222)
        self.assertIsNotNone(traffic)
        self.assertEqual(traffic["client_to_server"]["total"], 3030)
        self.assertIsNone(traffic["client_to_server"]["handshake"])

    def test_empty_capture_is_not_evidence(self):
        # A client that never connected (e.g. UNSUPPORTED cases) leaves a
        # header-only pcap. That is an absence of evidence, not zeros.
        import struct
        import tempfile
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 276)
        with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
            handle.write(header)
            handle.flush()
            self.assertIsNone(parse_case_pcap(Path(handle.name), "tls", 9443))


if __name__ == "__main__":
    unittest.main()


class GoProbeCommandTests(unittest.TestCase):
    def test_go_command_embeds_run_scoped_path_and_ca(self):
        command = build_probe_command(
            _case(client="u2604go", client_tool="go"),
            run_id="run-20990101T000000Z")
        self.assertIn("pqc-probe -addr nginx:9443", command)
        self.assertIn("-name nginx", command)
        self.assertIn("-ca /pki/ca.crt", command)
        self.assertIn("-path /probe/run-20990101T000000Z/tls-nginx-default-hybrid-u2604",
                      command)

    def test_go_groups_option_adds_curves_flag(self):
        command = build_probe_command(
            _case(client="u2604go", client_tool="go",
                  options={"groups": "X25519"}),
            run_id="run-A")
        self.assertIn("-curves X25519", command)

    def test_go_without_groups_omits_curves_flag(self):
        command = build_probe_command(
            _case(client="u2604go", client_tool="go"), run_id="run-A")
        self.assertNotIn("-curves", command)

    def test_go_version_command_is_genuine_runtime_version(self):
        from pqc_check.runner import _VERSION_COMMANDS
        self.assertEqual("pqc-probe -version", _VERSION_COMMANDS["go"])

    def test_go_client_image_recorded(self):
        from pqc_check.runner import CLIENT_IMAGES
        self.assertIn("u2604go", CLIENT_IMAGES)
        self.assertIn("golang-1.26-go", CLIENT_IMAGES["u2604go"])


class ResumeCommandTests(unittest.TestCase):
    """options.resume drives a two-step s_client probe: the first
    connection saves a session ticket (-sess_out), the second replays
    it (-sess_in). stdin stays open on the first connection so the
    post-handshake NewSessionTicket is actually read."""

    def test_resume_option_builds_two_step_session_command(self):
        command = build_probe_command(
            _case(case_id="tls-nginx-resumption-default-hybrid-u2604",
                  options={"resume": True}),
            "run-20261205T000000Z")
        self.assertEqual(2, command.count("openssl s_client"))
        self.assertIn("-sess_out /tmp/pqc-sess.bin", command)
        self.assertIn("-sess_in /tmp/pqc-sess.bin", command)
        self.assertIn("sleep 2", command)
        self.assertIn("rm -f /tmp/pqc-sess.bin", command)

    def test_resume_combines_with_group_pinning(self):
        command = build_probe_command(
            _case(options={"resume": True, "groups": "X25519MLKEM768"}),
            "run-20261205T000000Z")
        self.assertEqual(2, command.count("-groups X25519MLKEM768"))

    def test_no_resume_option_keeps_single_connection_command(self):
        command = build_probe_command(_case(), "run-20261205T000000Z")
        self.assertEqual(1, command.count("openssl s_client"))
        self.assertNotIn("-sess_out", command)


class VpnProbeCommandTests(unittest.TestCase):
    """Phase 3: VPN cases dispatch to the probe scripts baked into
    lab-client-vpn; capture is UDP; the target scheme is vpn://."""

    def _vpn_case(self, tool, **overrides):
        fields = dict(case_id="vpn-x", service="vpn", client="vpn",
                      client_tool=tool, server="ipsec", host="ipsec",
                      port=500, policy="vpn-hybrid-required", options={})
        fields.update(overrides)
        return _case(**fields)

    def test_swanctl_command_passes_server_and_proposal(self):
        case = self._vpn_case(
            "swanctl",
            options={"ike_proposal": "aes256-sha256-x25519-ke1_mlkem768"})
        self.assertEqual(
            "probe-swanctl.sh ipsec aes256-sha256-x25519-ke1_mlkem768",
            build_probe_command(case, "run-x"))

    def test_openvpn_command_omits_groups_by_default(self):
        case = self._vpn_case("openvpn", host="openvpn", server="openvpn",
                              port=1194)
        self.assertEqual("probe-openvpn.sh openvpn",
                         build_probe_command(case, "run-x"))

    def test_openvpn_command_passes_tls_groups(self):
        case = self._vpn_case("openvpn", host="openvpn-classical",
                              server="openvpn-classical", port=1194,
                              options={"tls_groups": "X25519"})
        self.assertEqual("probe-openvpn.sh openvpn-classical X25519",
                         build_probe_command(case, "run-x"))

    def test_rosenpass_default_scenario(self):
        case = self._vpn_case("rosenpass", host="wireguard",
                              server="wireguard", port=10000)
        self.assertEqual("probe-rosenpass.sh wireguard",
                         build_probe_command(case, "run-x"))

    def test_rosenpass_scenario_option(self):
        case = self._vpn_case("rosenpass", host="wireguard",
                              server="wireguard", port=10000,
                              options={"scenario": "no_handshake"})
        self.assertEqual("probe-rosenpass.sh wireguard no_handshake",
                         build_probe_command(case, "run-x"))

    def test_wg_stock_command(self):
        case = self._vpn_case("wg", host="wireguard-stock",
                              server="wireguard-stock", port=10000)
        self.assertEqual("probe-wg-stock.sh wireguard-stock",
                         build_probe_command(case, "run-x"))

    def test_vpn_tools_have_parsers(self):
        from pqc_check.runner import _PARSERS
        for tool in ("swanctl", "openvpn", "rosenpass", "wg"):
            self.assertIn(tool, _PARSERS)

    def test_vpn_client_image_and_version_commands(self):
        from pqc_check.runner import CLIENT_IMAGES, _VERSION_COMMANDS
        self.assertIn("vpn", CLIENT_IMAGES)
        for tool in ("swanctl", "openvpn", "rosenpass", "wg"):
            self.assertIn(tool, _VERSION_COMMANDS)

    def test_vpn_cases_capture_udp(self):
        from pqc_check.runner import _capture_protocol
        self.assertEqual("udp", _capture_protocol(self._vpn_case("wg")))
        self.assertEqual("tcp", _capture_protocol(_case()))

    def test_vpn_target_uses_vpn_scheme(self):
        from pqc_check.runner import _target
        self.assertEqual("vpn://ipsec:500",
                         _target(self._vpn_case("swanctl")))
        self.assertEqual("https://nginx:9443", _target(_case()))
