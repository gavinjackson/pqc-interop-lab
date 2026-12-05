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
from pqc_check.runner import build_probe_command, probe_path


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

    def test_curl_command_embeds_run_scoped_path(self):
        command = build_probe_command(_case(client_tool="curl"),
                                      run_id="run-20990101T000000Z")
        self.assertIn("/probe/run-20990101T000000Z/tls-nginx-default-hybrid-u2604",
                      command)

    def test_same_case_different_runs_produce_different_commands(self):
        first = build_probe_command(_case(), run_id="run-A")
        second = build_probe_command(_case(), run_id="run-B")
        self.assertNotEqual(first, second)


if __name__ == "__main__":
    unittest.main()
