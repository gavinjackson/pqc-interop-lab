import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from pqc_check.report import (
    CaseResult,
    ReportError,
    build_report,
    render_console,
    render_html,
    render_junit,
    semantic_digest,
    validate_report,
    write_reports,
)


def result(case_id="case-1", status="PASS", target="ssh://127.0.0.1:2222"):
    return CaseResult(
        case_id=case_id,
        target=target,
        service="ssh",
        client="openssh",
        client_version="10.2p1",
        policy="hybrid-required",
        policy_version="1.0.0",
        expected="success",
        observed="success",
        key_exchange="mlkem768x25519-sha256",
        authentication="ssh-ed25519",
        protocol="SSH-2.0",
        cipher="chacha20-poly1305@openssh.com",
        status=status,
        reason="observed connection and algorithms match policy",
        evidence_sources=["evidence/raw/case-1.json"],
    )


class ReportTests(unittest.TestCase):
    def test_summary_is_derived_from_result_statuses(self):
        report = build_report(
            [result("a", "PASS"), result("b", "FAIL"), result("c", "UNSUPPORTED"), result("d", "INCONCLUSIVE")],
            run_id="run-1",
            timestamp="2026-12-05T00:00:00Z",
        )
        self.assertEqual(
            report["summary"],
            {"total": 4, "pass": 4 - 3, "fail": 1, "unsupported": 1, "inconclusive": 1},
        )

    def test_count_reconciliation_rejects_tampering(self):
        report = build_report([result()], run_id="run-1", timestamp="2026-12-05T00:00:00Z")
        report["summary"]["pass"] = 99
        with self.assertRaisesRegex(ReportError, "summary"):
            validate_report(report)

    def test_console_and_html_show_the_same_counts(self):
        report = build_report([result(), result("b", "FAIL")], "run-1", "2026-12-05T00:00:00Z")
        expected = "total=2 pass=1 fail=1 unsupported=0 inconclusive=0"
        self.assertIn(expected, render_console(report))
        self.assertIn(expected, render_html(report))

    def test_html_escapes_untrusted_result_fields(self):
        hostile = result(target="ssh://127.0.0.1:2222<script>alert(1)</script>")
        report = build_report([hostile], "run-1", "2026-12-05T00:00:00Z")
        html = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_junit_marks_unsupported_and_inconclusive_as_skipped(self):
        report = build_report(
            [result("a", "UNSUPPORTED"), result("b", "INCONCLUSIVE"), result("c", "FAIL")],
            "run-1",
            "2026-12-05T00:00:00Z",
        )
        xml = render_junit(report)
        self.assertEqual(xml.getroot().attrib["tests"], "3")
        self.assertEqual(xml.getroot().attrib["failures"], "1")
        self.assertEqual(xml.getroot().attrib["skipped"], "2")

    def test_semantic_repeatability_ignores_run_identity(self):
        first = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        second = build_report([result()], "run-2", "2026-12-05T00:01:00Z")
        self.assertEqual(semantic_digest(first), semantic_digest(second))

    def test_write_reports_emits_all_required_formats(self):
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        with tempfile.TemporaryDirectory() as directory:
            paths = write_reports(report, directory)
            self.assertEqual(
                {path.name for path in paths},
                {"results.json", "junit.xml", "report.html", "console.txt"},
            )
            loaded = json.loads((Path(directory) / "results.json").read_text())
            self.assertEqual(loaded["schema_version"], "1.2")

    def test_resumed_field_serializes_and_defaults_to_null(self):
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        self.assertIsNone(report["results"][0]["resumed"])
        resumed_result = result()
        object.__setattr__(resumed_result, "resumed", True)
        report = build_report([resumed_result], "run-1", "2026-12-05T00:00:00Z")
        self.assertIs(report["results"][0]["resumed"], True)

# Genuine byte counts from tests/fixtures/tls-success-hybrid-u2604.pcap
# (evidence/spike/pcap/ground-truth.txt), reused here as report payload.
TRAFFIC = {
    "packets": 15,
    "client_to_server": {"total": 1651, "handshake": 1553, "alert": 0,
                         "application_data": 98},
    "server_to_client": {"total": 3556, "handshake": 1221, "alert": 0,
                         "application_data": 2335},
}
PCAP_SHA = "71502bcfef59f69e48e3f4c47ac3a9793842c80c3f026722d0c712243e4872ef"


class PcapEvidenceTests(unittest.TestCase):
    def test_pcap_fields_default_to_explicit_nulls(self):
        row = result().to_dict()
        self.assertIsNone(row["pcap_path"])
        self.assertIsNone(row["pcap_sha256"])
        self.assertIsNone(row["traffic_bytes"])

    def test_report_carries_pcap_evidence_when_present(self):
        row = replace(result(), pcap_path="raw/case-1.pcap",
                      pcap_sha256=PCAP_SHA, traffic_bytes=TRAFFIC).to_dict()
        self.assertEqual(row["pcap_path"], "raw/case-1.pcap")
        self.assertEqual(row["pcap_sha256"], PCAP_SHA)
        self.assertEqual(row["traffic_bytes"]["client_to_server"]["total"], 1651)

    def test_semantic_digest_ignores_pcap_evidence(self):
        plain = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        captured = build_report(
            [replace(result(), pcap_path="raw/case-1.pcap",
                     pcap_sha256=PCAP_SHA, traffic_bytes=TRAFFIC)],
            "run-1", "2026-12-05T00:00:00Z")
        # Verdicts must not depend on byte counts: retransmissions and
        # timing make them differ between otherwise identical runs.
        self.assertEqual(semantic_digest(plain), semantic_digest(captured))

    def test_console_line_shows_traffic_bytes_when_present(self):
        report = build_report(
            [replace(result(), pcap_path="raw/case-1.pcap",
                     pcap_sha256=PCAP_SHA, traffic_bytes=TRAFFIC)],
            "run-1", "2026-12-05T00:00:00Z")
        self.assertIn("bytes=1651/3556", render_console(report))


if __name__ == "__main__":
    unittest.main()


class VpnReportTests(unittest.TestCase):
    def test_vpn_service_result_validates_against_schema(self):
        vpn = replace(result(), service="vpn", target="vpn://ipsec:500",
                      client="swanctl", key_exchange="X25519MLKEM768",
                      authentication="rsa-2048", protocol="IKEv2")
        report = build_report([vpn], "run-1", "2026-12-05T00:00:00Z")
        validate_report(report, Path("schemas/result-summary.schema.json"))
