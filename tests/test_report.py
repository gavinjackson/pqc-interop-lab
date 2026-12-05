import json
import tempfile
import unittest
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
            self.assertEqual(loaded["schema_version"], "1.0")


if __name__ == "__main__":
    unittest.main()
