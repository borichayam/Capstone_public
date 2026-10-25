"""Bounded reflection and re-planning for non-conclusive execution outcomes."""
from __future__ import annotations

from .schemas import ExecutionStatus, Outcome, ScenarioResult


def reflect(result: ScenarioResult, *, replans_used: int, max_replans: int) -> dict:
    if result.outcome in {Outcome.SECURE, Outcome.VULNERABLE}:
        return {"category": "terminal_security_observation", "replannable": False,
                "reason": "validated security outcome; no retry"}
    if result.outcome in {Outcome.BLOCKED_BY_POLICY, Outcome.GENERATION_FAILED}:
        return {"category": "policy_or_generation_boundary", "replannable": False,
                "reason": "re-planning cannot widen policy or invent an adapter"}
    transient = result.execution_status in {ExecutionStatus.TIMEOUT, ExecutionStatus.ERROR}
    control_failed = "positive control" in result.reason.lower()
    allowed = replans_used < max_replans and (transient or control_failed)
    category = "transient_execution" if transient else "positive_control_failure" if control_failed else "unexpected_observation"
    return {"category": category, "replannable": allowed,
            "reason": "retry same approved scenario with a fresh request budget" if allowed
                      else "no safe alternative plan within the approved adapter"}


def replan(result: ScenarioResult, reflection: dict, sequence: int) -> dict:
    return {
        "replan_id": f"{result.scenario_id}-R{sequence}",
        "action": "retry_approved_scenario",
        "target": result.target,
        "changes": ["fresh_request_budget"],
        "preserved": ["method", "path_template", "actor", "request_body", "policy_gate", "validator"],
        "reason": reflection["reason"],
    }


def attempt_summary(result: ScenarioResult, attempt: int) -> dict:
    return {"attempt": attempt, "outcome": result.outcome.value,
            "execution_status": result.execution_status.value, "reason": result.reason}
