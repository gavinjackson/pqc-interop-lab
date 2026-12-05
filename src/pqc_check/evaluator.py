"""Policy evaluation using only observed negotiation evidence."""

from __future__ import annotations

from dataclasses import dataclass

from pqc_check.policy import Policy


@dataclass(frozen=True)
class Observation:
    connection: str
    key_exchange: str | None = None
    authentication: str | None = None
    protocol: str | None = None
    cipher: str | None = None
    failure_reason: str | None = None
    alert: str | None = None  # observed TLS alert name, or "tcp_close"
    resumed: bool | None = None  # None unless the probe attempted resumption


@dataclass(frozen=True)
class Evaluation:
    status: str
    reason: str


def _check_algorithm(
    field: str, observed: str | None, rule: dict[str, list[str]]
) -> Evaluation | None:
    if observed is None:
        return Evaluation("INCONCLUSIVE", f"{field} evidence is unavailable")
    allowed = rule.get("any_of")
    if allowed and observed not in allowed:
        return Evaluation(
            "FAIL", f"{field} '{observed}' is outside policy set {allowed}"
        )
    return None


def evaluate(
    policy: Policy,
    observation: Observation,
    expected_connection: str,
    expected_alert: str | None = None,
    require_resumption: bool = False,
) -> Evaluation:
    """Return PASS/FAIL/UNSUPPORTED/INCONCLUSIVE without inference."""
    if expected_connection not in {"success", "rejected"}:
        raise ValueError("expected_connection must be 'success' or 'rejected'")
    if observation.connection == "unsupported":
        return Evaluation(
            "UNSUPPORTED",
            observation.failure_reason or "client cannot express the requested test",
        )
    if observation.connection == "error":
        return Evaluation(
            "INCONCLUSIVE", observation.failure_reason or "harness error"
        )
    if observation.connection not in {"success", "rejected"}:
        return Evaluation(
            "INCONCLUSIVE", f"unknown connection outcome '{observation.connection}'"
        )
    if expected_connection == "rejected":
        if observation.connection == "rejected":
            if expected_alert is None:
                return Evaluation("PASS", "expected rejection observed")
            if observation.alert is None:
                return Evaluation(
                    "INCONCLUSIVE",
                    "alert evidence is unavailable for a rejection that must "
                    f"name alert '{expected_alert}'",
                )
            if observation.alert != expected_alert:
                return Evaluation(
                    "FAIL",
                    f"expected alert '{expected_alert}' but observed "
                    f"'{observation.alert}'",
                )
            return Evaluation(
                "PASS",
                f"expected rejection with alert '{expected_alert}' observed",
            )
        return Evaluation("FAIL", "connection succeeded but rejection was required")
    if observation.connection == "rejected":
        return Evaluation(
            "FAIL", observation.failure_reason or "unexpected connection rejection"
        )

    if require_resumption:
        if observation.resumed is None:
            return Evaluation(
                "INCONCLUSIVE",
                "resumption evidence unavailable: the transcript has no "
                "session-reuse line, so resumption cannot be judged",
            )
        if observation.resumed is False:
            return Evaluation(
                "FAIL",
                "resumption required but the server issued a new session",
            )

    for field, observed, rule in (
        ("key_exchange", observation.key_exchange, policy.key_exchange),
        ("authentication", observation.authentication, policy.authentication),
        ("protocol", observation.protocol, policy.protocol),
    ):
        if not rule:
            # The policy does not constrain this field; it is not judged.
            continue
        problem = _check_algorithm(field, observed, rule)
        if problem is not None:
            return problem
    return Evaluation("PASS", "observed connection and algorithms match policy")
