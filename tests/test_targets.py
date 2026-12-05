import unittest

from pqc_check.targets import TargetError, parse_target


class TargetTests(unittest.TestCase):
    def test_accepts_local_tls_fixture(self):
        target = parse_target("https://127.0.0.1:8443")
        self.assertEqual(target.service, "tls")
        self.assertEqual(target.host, "127.0.0.1")
        self.assertEqual(target.port, 8443)
        self.assertFalse(target.external)

    def test_accepts_local_ssh_fixture(self):
        target = parse_target("ssh://localhost:2222")
        self.assertEqual(target.service, "ssh")
        self.assertEqual(target.port, 2222)

    def test_external_target_requires_explicit_authorisation_flag(self):
        with self.assertRaisesRegex(TargetError, "allow-external"):
            parse_target("https://staging.example.com")

    def test_explicit_external_target_is_not_rewritten(self):
        target = parse_target("https://staging.example.com:9443", allow_external=True)
        self.assertEqual(target.host, "staging.example.com")
        self.assertEqual(target.port, 9443)
        self.assertTrue(target.external)

    def test_rejects_embedded_credentials(self):
        with self.assertRaisesRegex(TargetError, "credentials"):
            parse_target("https://user:secret@127.0.0.1:8443", allow_external=True)

    def test_rejects_non_target_path(self):
        with self.assertRaisesRegex(TargetError, "path"):
            parse_target("https://127.0.0.1:8443/admin")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaisesRegex(TargetError, "scheme"):
            parse_target("ftp://127.0.0.1:21")


if __name__ == "__main__":
    unittest.main()
