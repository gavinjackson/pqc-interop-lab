import json
import unittest
from pathlib import Path

from pqc_check.policy import PolicyError, load_policy


class PolicyTests(unittest.TestCase):
    def write_policy(self, tmp_path: Path, **overrides) -> Path:
        document = {
            "schema_version": "1.0",
            "policy_version": "1.0.0",
            "name": "hybrid-required",
            "service": "ssh",
            "key_exchange": {"any_of": ["mlkem768x25519-sha256"]},
            "authentication": {"any_of": ["ssh-ed25519"]},
        }
        document.update(overrides)
        path = tmp_path / "policy.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_loads_versioned_policy(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            policy = load_policy(self.write_policy(Path(directory)))
        self.assertEqual(policy.name, "hybrid-required")
        self.assertEqual(policy.policy_version, "1.0.0")
        self.assertEqual(policy.key_exchange["any_of"], ["mlkem768x25519-sha256"])

    def test_rejects_unsupported_schema_version(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(Path(directory), schema_version="2.0")
            with self.assertRaisesRegex(PolicyError, "schema_version"):
                load_policy(path)

    def test_rejects_invalid_policy_version(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(Path(directory), policy_version="latest")
            with self.assertRaisesRegex(PolicyError, "policy_version"):
                load_policy(path)

    def test_rejects_non_object_key_exchange(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(Path(directory), key_exchange="MLKEM1024")
            with self.assertRaisesRegex(PolicyError, "key_exchange"):
                load_policy(path)


class VpnServiceTests(unittest.TestCase):
    """Phase 3: VPN policies (IPsec/OpenVPN/WireGuard) use service 'vpn'.

    The observed key-exchange evidence differs per family (IKE proposal,
    OpenSSL group name, rosenpass PSK marker) but the policy document shape
    is unchanged; only the service vocabulary widens.
    """

    def write_policy(self, tmp_path: Path, **overrides) -> Path:
        document = {
            "schema_version": "1.0",
            "policy_version": "1.0.0",
            "name": "vpn-hybrid-required",
            "service": "vpn",
            "key_exchange": {"any_of": ["X25519MLKEM768"]},
            "authentication": {},
        }
        document.update(overrides)
        path = tmp_path / "policy.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_vpn_service_accepted(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            policy = load_policy(self.write_policy(Path(directory)))
        self.assertEqual("vpn", policy.service)

    def test_unknown_service_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_policy(Path(directory), service="ftp")
            with self.assertRaisesRegex(PolicyError, "service"):
                load_policy(path)


if __name__ == "__main__":
    unittest.main()
