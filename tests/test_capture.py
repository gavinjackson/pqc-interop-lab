"""Tests for the per-case capture sidecar command builders.

Capture hygiene (Phase 2): NET_RAW/NET_ADMIN are granted to the capture
container only, at `docker run` time; capture is scoped to one case via
--network container:lab-client-<client> plus a tcpdump port filter, and
the sidecar is --rm'd after a SIGTERM stop.
"""

import unittest

from pqc_check import capture


class CaptureCommandTests(unittest.TestCase):
    def test_start_command_scopes_to_client_namespace(self):
        argv = capture.start_command(
            "lab-capture-run-x-tls-a", "lab-client-u2604",
            "/run/raw", "tls-a.pcap", 9443)
        joined = " ".join(argv)
        self.assertIn("--network container:lab-client-u2604", joined)
        self.assertIn("--cap-add NET_RAW", joined)
        self.assertIn("--cap-add NET_ADMIN", joined)
        self.assertIn("--rm", joined)
        self.assertIn("-v /run/raw:/capture", joined)
        self.assertIn("-w /capture/tls-a.pcap", joined)
        self.assertIn(capture.CAPTURE_IMAGE, argv)
        self.assertTrue(joined.endswith("tcp and port 9443"))

    def test_start_command_is_detached(self):
        argv = capture.start_command(
            "n", "lab-client-u2204", "/d", "f.pcap", 2222)
        self.assertIn("-d", argv)

    def test_stop_command_uses_sigterm_with_grace(self):
        argv = capture.stop_command("lab-capture-run-x-tls-a")
        self.assertEqual(argv, ["docker", "stop", "-t", "5",
                                "lab-capture-run-x-tls-a"])

    def test_capture_name_includes_run_and_case(self):
        name = capture.capture_name("run-20261205T000000Z",
                                    "tls-nginx-default-hybrid-u2604")
        self.assertEqual(
            name, "lab-capture-run-20261205T000000Z-tls-nginx-default-hybrid-u2604")

    def test_sha256_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"pqc-interop-lab")
            path = handle.name
        self.assertEqual(
            capture.sha256_file(path),
            "745bbcc8f742e558b174be8d2caca24b55c95f630ab843d770c3b4c10cdc5a19")


if __name__ == "__main__":
    unittest.main()
