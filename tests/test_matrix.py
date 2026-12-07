"""Matrix definition loading and validation."""

import json
from pathlib import Path
import tempfile
import unittest

from pqc_check.matrix import MatrixError, load_matrix


def document(cases):
    return {"schema_version": "1.0", "name": "test-matrix", "cases": cases}


def valid_case(**overrides):
    case = {
        "case_id": "case-1",
        "service": "tls",
        "client": "u2604",
        "client_tool": "openssl",
        "server": "nginx",
        "host": "nginx",
        "port": 9443,
        "profile": "default",
        "policy": "hybrid-required-tls",
        "expected": "success",
    }
    case.update(overrides)
    return case


def write_tmp(document_dict):
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(document_dict, handle)
    handle.close()
    return Path(handle.name)


class LoadMatrixTests(unittest.TestCase):
    def test_valid_matrix_loads(self):
        matrix = load_matrix(write_tmp(document([valid_case()])))
        self.assertEqual("test-matrix", matrix.name)
        self.assertEqual("1.0", matrix.schema_version)
        self.assertEqual("case-1", matrix.cases[0].case_id)
        self.assertEqual(9443, matrix.cases[0].port)

    def test_rejects_wrong_schema_version(self):
        with self.assertRaisesRegex(MatrixError, "schema_version"):
            doc = document([valid_case()])
            doc["schema_version"] = "9.9"
            load_matrix(write_tmp(doc))

    def test_rejects_duplicate_case_ids(self):
        with self.assertRaisesRegex(MatrixError, "duplicate"):
            load_matrix(write_tmp(document([valid_case(), valid_case()])))

    def test_rejects_unknown_service(self):
        with self.assertRaisesRegex(MatrixError, "service"):
            load_matrix(write_tmp(document([valid_case(service="ftp")])))

    def test_rejects_unknown_expected(self):
        with self.assertRaisesRegex(MatrixError, "expected"):
            load_matrix(write_tmp(document([valid_case(expected="maybe")])))

    def test_rejects_port_out_of_range(self):
        with self.assertRaisesRegex(MatrixError, "port"):
            load_matrix(write_tmp(document([valid_case(port=70000)])))

    def test_rejects_unknown_client_tool(self):
        with self.assertRaisesRegex(MatrixError, "client_tool"):
            load_matrix(write_tmp(document([valid_case(client_tool="wget")])))

    def test_missing_file_raises(self):
        with self.assertRaises(MatrixError):
            load_matrix(Path("/nonexistent/matrix.json"))


if __name__ == "__main__":
    unittest.main()

class ExpectedAlertTests(unittest.TestCase):
    def test_expected_alert_accepted_on_rejection_case(self):
        matrix = load_matrix(write_tmp(document([
            valid_case(expected="rejected", expected_alert="handshake_failure")])))
        self.assertEqual("handshake_failure", matrix.cases[0].expected_alert)

    def test_expected_alert_defaults_to_none(self):
        matrix = load_matrix(write_tmp(document([valid_case()])))
        self.assertIsNone(matrix.cases[0].expected_alert)

    def test_unknown_alert_value_rejected(self):
        with self.assertRaisesRegex(MatrixError, "expected_alert"):
            load_matrix(write_tmp(document([
                valid_case(expected="rejected", expected_alert="bad_alert")])))

    def test_expected_alert_on_success_case_rejected(self):
        with self.assertRaisesRegex(MatrixError, "expected_alert"):
            load_matrix(write_tmp(document([
                valid_case(expected="success", expected_alert="handshake_failure")])))


class VpnMatrixTests(unittest.TestCase):
    """Phase 3: VPN cases extend the matrix vocabulary.

    Service 'vpn' with a dedicated 'vpn' client container and the four VPN
    probe tools (swanctl, openvpn, rosenpass, wg). Rejected IPsec proposals
    surface the genuine strongSwan alert 'no_proposal_chosen'; rejected
    rosenpass installs surface 'psk_not_installed'/'no_handshake'.
    """

    def test_vpn_service_and_tools_accepted(self):
        matrix = load_matrix(write_tmp(document([valid_case(
            service="vpn", client="vpn", client_tool="swanctl",
            server="ipsec", host="ipsec", port=500)])))
        self.assertEqual("vpn", matrix.cases[0].service)
        self.assertEqual("swanctl", matrix.cases[0].client_tool)

    def test_all_vpn_client_tools_accepted(self):
        for tool in ("swanctl", "openvpn", "rosenpass", "wg"):
            matrix = load_matrix(write_tmp(document([valid_case(
                service="vpn", client="vpn", client_tool=tool,
                server="ipsec", host="ipsec", port=500)])))
            self.assertEqual(tool, matrix.cases[0].client_tool)

    def test_no_proposal_chosen_alert_accepted(self):
        matrix = load_matrix(write_tmp(document([valid_case(
            service="vpn", client="vpn", client_tool="swanctl",
            server="ipsec", host="ipsec", port=500,
            expected="rejected", expected_alert="no_proposal_chosen")])))
        self.assertEqual("no_proposal_chosen", matrix.cases[0].expected_alert)

    def test_rosenpass_rejection_alerts_accepted(self):
        for alert in ("psk_not_installed", "no_handshake"):
            matrix = load_matrix(write_tmp(document([valid_case(
                service="vpn", client="vpn", client_tool="rosenpass",
                server="wireguard", host="wireguard", port=10000,
                expected="rejected", expected_alert=alert)])))
            self.assertEqual(alert, matrix.cases[0].expected_alert)


class VpnCaseInventoryTests(unittest.TestCase):
    """The shipped matrix carries exactly 10 vpn cases (41 -> 51 total)."""

    def setUp(self):
        root = Path(__file__).resolve().parent.parent
        self.matrix = load_matrix(root / "matrix" / "matrix.json")

    def test_matrix_has_51_cases(self):
        self.assertEqual(51, len(self.matrix.cases))

    def test_ten_vpn_cases_cover_all_tools_and_servers(self):
        vpn = [c for c in self.matrix.cases if c.service == "vpn"]
        self.assertEqual(10, len(vpn))
        self.assertEqual(
            {"swanctl", "openvpn", "rosenpass", "wg"},
            {c.client_tool for c in vpn})
        self.assertEqual(
            {"ipsec", "ipsec-legacy", "openvpn", "openvpn-classical",
             "wireguard", "wireguard-stock"},
            {c.server for c in vpn})
        for case in vpn:
            self.assertEqual("vpn", case.client)

    def test_vpn_policies_exist_and_target_vpn_service(self):
        from pqc_check.policy import load_policy
        root = Path(__file__).resolve().parent.parent
        vpn = [c for c in self.matrix.cases if c.service == "vpn"]
        policies = {c.policy for c in vpn}
        for name in policies:
            policy = load_policy(root / "policies" / f"{name}.json")
            self.assertEqual("vpn", policy.service)


class RealMatrixTests(unittest.TestCase):
    """The shipped matrix.json and policies/ must stay consistent."""

    REPO = Path(__file__).resolve().parent.parent

    def test_shipped_matrix_loads_and_references_existing_policies(self):
        from pqc_check.policy import load_policy
        matrix = load_matrix(self.REPO / "matrix" / "matrix.json")
        for case in matrix.cases:
            load_policy(self.REPO / "policies" / f"{case.policy}.json")

    def test_mldsa_authentication_cases_present(self):
        matrix = load_matrix(self.REPO / "matrix" / "matrix.json")
        case_ids = {case.case_id for case in matrix.cases}
        expected = {
            "tls-nginx-mldsa44-pure-u2604",
            "tls-nginx-mldsa65-pure-u2604",
            "tls-nginx-mldsa87-pure-u2604",
            "tls-nginx-mldsa65-mixed-u2604",
            "tls-nginx-mldsa65-pure-legacy-u2204",
            "tls-nginx-mldsa65-mixed-legacy-u2204",
            "tls-nginx-mldsa65-classical-sigalgs-u2604",
            "tls-apache-mldsa65-pure-u2604",
            "tls-apache-mldsa65-mixed-u2604",
        }
        self.assertEqual(expected, case_ids & expected)

    def test_mldsa_policies_load(self):
        from pqc_check.policy import load_policy
        for level in ("44", "65", "87"):
            policy = load_policy(
                self.REPO / "policies" / f"mldsa{level}-required-tls.json")
            self.assertEqual([f"ML-DSA-{level}"],
                             policy.authentication["any_of"])

    def test_go_client_cases_present(self):
        matrix = load_matrix(self.REPO / "matrix" / "matrix.json")
        go_cases = {case.case_id: case for case in matrix.cases
                    if case.client_tool == "go"}
        expected = {
            "tls-go-default-hybrid-u2604go",
            "tls-go-hybrid-required-u2604go",
            "tls-go-classical-only-u2604go",
            "tls-go-pure-mlkem1024-rejected-u2604go",
            "tls-go-mldsa65-pure-rejected-u2604go",
            "tls-go-hybrid-required-classical-control-u2604go",
            "tls-go-apache-default-hybrid-u2604go",
        }
        self.assertEqual(expected, set(go_cases))
        for case in go_cases.values():
            self.assertEqual("u2604go", case.client)

    def test_go_negative_cases_expect_handshake_failure(self):
        matrix = load_matrix(self.REPO / "matrix" / "matrix.json")
        negatives = {case.case_id: case for case in matrix.cases
                     if case.client_tool == "go" and case.expected == "rejected"}
        self.assertEqual(3, len(negatives))
        for case in negatives.values():
            self.assertEqual("handshake_failure", case.expected_alert)

    def test_go_policies_do_not_constrain_authentication(self):
        # Go's ConnectionState cannot observe the handshake-level signature,
        # so any policy whose verdict would be computed from a Go observation
        # must leave authentication free. Rejected cases are exempt: the
        # policy is never evaluated against an observation when the handshake
        # fails, so the mldsa65-required-tls negative is safe.
        from pqc_check.policy import load_policy
        matrix = load_matrix(self.REPO / "matrix" / "matrix.json")
        for case in matrix.cases:
            if case.client_tool != "go" or case.expected != "success":
                continue
            policy = load_policy(self.REPO / "policies" / f"{case.policy}.json")
            # load_policy normalises an absent block to an empty dict.
            self.assertEqual({}, policy.authentication)


class ResumptionMatrixTests(unittest.TestCase):
    """The TLS 1.3 resumption stretch: cases exist and carry both the
    probe-driving option (resume) and the evaluation requirement
    (require_resumption)."""

    REPO = Path(__file__).resolve().parent.parent

    def test_resumption_cases_present(self):
        matrix = load_matrix(self.REPO / "matrix" / "matrix.json")
        by_id = {case.case_id: case for case in matrix.cases}
        expected = {
            "tls-nginx-resumption-default-hybrid-u2604",
            "tls-nginx-resumption-hybrid-required-u2604",
            "tls-nginx-resumption-classical-u2604",
            "tls-apache-resumption-default-hybrid-u2604",
        }
        self.assertEqual(expected, set(by_id) & expected)
        for case_id in sorted(expected):
            self.assertTrue(by_id[case_id].options.get("resume"),
                            f"{case_id}: options.resume missing")
            self.assertTrue(by_id[case_id].options.get("require_resumption"),
                            f"{case_id}: options.require_resumption missing")
