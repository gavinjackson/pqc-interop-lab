import unittest

from pqc_check.evaluator import Observation, evaluate
from pqc_check.policy import Policy


def policy(**changes):
    values = {
        "schema_version": "1.0",
        "policy_version": "1.0.0",
        "name": "hybrid-required",
        "service": "ssh",
        "key_exchange": {"any_of": ["mlkem768x25519-sha256"]},
        "authentication": {"any_of": ["ssh-ed25519"]},
        "protocol": {},
    }
    values.update(changes)
    return Policy(**values)


def observation(**changes):
    values = {
        "connection": "success",
        "key_exchange": "mlkem768x25519-sha256",
        "authentication": "ssh-ed25519",
        "protocol": "SSH-2.0",
        "cipher": "chacha20-poly1305@openssh.com",
        "failure_reason": None,
    }
    values.update(changes)
    return Observation(**values)


class EvaluatorTests(unittest.TestCase):
    def test_passes_matching_positive_observation(self):
        result = evaluate(policy(), observation(), expected_connection="success")
        self.assertEqual(result.status, "PASS")

    def test_fails_algorithm_mismatch_even_when_connection_succeeds(self):
        result = evaluate(policy(), observation(key_exchange="curve25519-sha256"), "success")
        self.assertEqual(result.status, "FAIL")
        self.assertIn("key_exchange", result.reason)

    def test_does_not_infer_algorithm_from_connection_success(self):
        result = evaluate(policy(), observation(key_exchange=None), "success")
        self.assertEqual(result.status, "INCONCLUSIVE")
        self.assertIn("key_exchange", result.reason)

    def test_expected_rejection_is_a_passing_negative_test(self):
        result = evaluate(
            policy(),
            observation(connection="rejected", key_exchange=None, authentication=None),
            "rejected",
        )
        self.assertEqual(result.status, "PASS")
        self.assertIn("expected rejection", result.reason)

    def test_unexpected_rejection_fails(self):
        result = evaluate(policy(), observation(connection="rejected"), "success")
        self.assertEqual(result.status, "FAIL")

    def test_unexpected_success_against_rejection_control_fails(self):
        result = evaluate(policy(), observation(), "rejected")
        self.assertEqual(result.status, "FAIL")

    def test_incapable_client_is_unsupported_not_pass(self):
        result = evaluate(
            policy(),
            observation(connection="unsupported", key_exchange=None, authentication=None),
            "success",
        )
        self.assertEqual(result.status, "UNSUPPORTED")

    def test_missing_authentication_evidence_is_inconclusive(self):
        result = evaluate(policy(), observation(authentication=None), "success")
        self.assertEqual(result.status, "INCONCLUSIVE")
        self.assertIn("authentication", result.reason)

    def test_legacy_policy_passes_with_explicit_classical_observation(self):
        legacy = policy(
            name="legacy-permitted",
            key_exchange={"any_of": ["curve25519-sha256", "mlkem768x25519-sha256"]},
        )
        result = evaluate(legacy, observation(key_exchange="curve25519-sha256"), "success")
        self.assertEqual(result.status, "PASS")


if __name__ == "__main__":
    unittest.main()

class AlertAssertionTests(unittest.TestCase):
    def test_rejection_with_matching_alert_passes(self):
        result = evaluate(
            policy(),
            observation(connection="rejected", key_exchange=None,
                        authentication=None, alert="handshake_failure"),
            "rejected", expected_alert="handshake_failure")
        self.assertEqual(result.status, "PASS")
        self.assertIn("handshake_failure", result.reason)

    def test_rejection_with_wrong_alert_fails(self):
        result = evaluate(
            policy(),
            observation(connection="rejected", key_exchange=None,
                        authentication=None, alert="protocol_version"),
            "rejected", expected_alert="handshake_failure")
        self.assertEqual(result.status, "FAIL")
        self.assertIn("protocol_version", result.reason)

    def test_rejection_without_alert_evidence_is_inconclusive(self):
        result = evaluate(
            policy(),
            observation(connection="rejected", key_exchange=None,
                        authentication=None, alert=None),
            "rejected", expected_alert="handshake_failure")
        self.assertEqual(result.status, "INCONCLUSIVE")

    def test_rejection_without_alert_requirement_stays_generic(self):
        result = evaluate(
            policy(),
            observation(connection="rejected", key_exchange=None,
                        authentication=None),
            "rejected")
        self.assertEqual(result.status, "PASS")
        self.assertIn("expected rejection", result.reason)


class ResumptionEvaluationTests(unittest.TestCase):
    """TLS 1.3 resumption stretch: a case only counts when the resumed
    session verifiably retains the policy's key exchange."""

    def test_resumed_session_with_required_kex_passes(self):
        result = evaluate(policy(), observation(resumed=True), "success",
                          require_resumption=True)
        self.assertEqual(result.status, "PASS")

    def test_new_session_when_resumption_required_fails(self):
        result = evaluate(policy(), observation(resumed=False), "success",
                          require_resumption=True)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("resum", result.reason)

    def test_missing_resumption_evidence_is_inconclusive(self):
        result = evaluate(policy(), observation(resumed=None), "success",
                          require_resumption=True)
        self.assertEqual(result.status, "INCONCLUSIVE")

    def test_resumption_not_required_by_default(self):
        result = evaluate(policy(), observation(resumed=None), "success")
        self.assertEqual(result.status, "PASS")

    def test_resumed_session_with_wrong_kex_still_fails(self):
        result = evaluate(
            policy(),
            observation(resumed=True, key_exchange="curve25519-sha256"),
            "success", require_resumption=True)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("key_exchange", result.reason)
