import unittest

from pqc_check.safety import SafetyError, validate_teardown


def state(**changes):
    value = {
        "project": "pqc-interop-lab",
        "managed": True,
        "type": "lxc",
        "node": "homelab",
        "ctid": 107,
        "hostname": "pqc-interop-lab",
        "bridge": "vmbr1",
        "unprivileged": True,
    }
    value.update(changes)
    return value


class TeardownSafetyTests(unittest.TestCase):
    def test_accepts_exact_lab_resource_and_confirmation(self):
        resource = validate_teardown(state(), "destroy pqc-interop-lab/107")
        self.assertEqual(resource.ctid, 107)
        self.assertEqual(resource.node, "homelab")

    def test_refuses_missing_or_mismatched_confirmation(self):
        with self.assertRaisesRegex(SafetyError, "confirmation"):
            validate_teardown(state(), "destroy pqc-interop-lab/102")

    def test_refuses_unrelated_project(self):
        with self.assertRaisesRegex(SafetyError, "project"):
            validate_teardown(state(project="other"), "destroy other/107")

    def test_refuses_unmanaged_resource(self):
        with self.assertRaisesRegex(SafetyError, "managed"):
            validate_teardown(state(managed=False), "destroy pqc-interop-lab/107")

    def test_refuses_unexpected_node(self):
        with self.assertRaisesRegex(SafetyError, "node"):
            validate_teardown(state(node="production"), "destroy pqc-interop-lab/107")

    def test_refuses_boolean_ctid(self):
        with self.assertRaisesRegex(SafetyError, "ctid"):
            validate_teardown(state(ctid=True), "destroy pqc-interop-lab/True")

    def test_refuses_privileged_container(self):
        with self.assertRaisesRegex(SafetyError, "unprivileged"):
            validate_teardown(state(unprivileged=False), "destroy pqc-interop-lab/107")

    def test_refuses_unexpected_bridge(self):
        with self.assertRaisesRegex(SafetyError, "bridge"):
            validate_teardown(state(bridge="vmbr0"), "destroy pqc-interop-lab/107")


if __name__ == "__main__":
    unittest.main()
