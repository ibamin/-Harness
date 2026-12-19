"""Iterative validation loop between the Policy Expert and Threat Analyst agents.

The loop exists to drive down the false-positive (FP) and false-negative (FN)
rates of a detection rule before it is ever considered for deployment. The Policy
Expert drafts and refines the rule; the Threat Analyst re-runs the samples in an
isolated environment and reports how the rule actually matched.

Flow
----
1. Policy Expert drafts an initial ``DetectionRule`` from the ``BehaviorReport``.
2. Policy Expert builds a ``RuleTestRequest`` for the current rule + samples.
3. Threat Analyst replays the samples in isolation and returns a
   ``ValidationReport``.
4. The loop checks whether the FP/FN rates are within the configured thresholds.
   - within thresholds  -> converged, return the finalized rule.
   - outside thresholds -> hand the ``ValidationReport`` back to the Policy
     Expert to improve the rule, then go to step 2.
5. If the iteration budget is exhausted without convergence, the loop escalates
   (audit + human approval gate) and returns the best rule produced so far.
"""

from __future__ import annotations

import inspect
import logging
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from ..config import FeedbackLoopConfig
from ..governance.approval import ApprovalGate
from ..governance.audit import AuditLogger
from ..models.contracts import (
    BehaviorReport,
    DetectionRule,
    RuleTestRequest,
    ValidationReport,
)
from ..models.enums import AgentRole

logger = logging.getLogger(__name__)


@dataclass
class LoopResult:
    """Summary of a completed feedback loop run."""

    rule: DetectionRule
    converged: bool
    escalated: bool
    iterations: int
    final_fp_rate: float
    final_fn_rate: float
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.rule_id,
            "converged": self.converged,
            "escalated": self.escalated,
            "iterations": self.iterations,
            "final_fp_rate": self.final_fp_rate,
            "final_fn_rate": self.final_fn_rate,
            "history": self.history,
        }


async def _resolve(value: Any) -> Any:
    """Await ``value`` if it is awaitable; otherwise return it as-is.

    Agent methods such as ``process`` are async, while small helpers like
    ``create_test_request`` may be synchronous. This keeps the loop agnostic.
    """
    if inspect.isawaitable(value):
        return await value
    return value


def _as_model(value: Any, model_cls: type[BaseModel]) -> BaseModel:
    """Coerce an agent return value into the expected pydantic contract."""
    if isinstance(value, model_cls):
        return value
    if isinstance(value, BaseModel):
        return model_cls.model_validate(value.model_dump())
    if isinstance(value, dict):
        return model_cls.model_validate(value)
    raise TypeError(
        f"Expected {model_cls.__name__}, dict, or BaseModel, got {type(value).__name__}"
    )


class FeedbackLoop:
    """Drives iterative FP/FN reduction for a single detection rule.

    Parameters
    ----------
    policy_agent:
        The Policy Expert agent. Must expose ``process`` and
        ``create_test_request``.
    analyst_agent:
        The Threat Analyst agent. Must expose ``process``.
    config:
        Convergence thresholds and iteration budget.
    audit:
        Records every inter-agent message and any escalation.
    approval:
        Human approval gate consulted when the loop escalates.
    """

    def __init__(
        self,
        policy_agent: Any,
        analyst_agent: Any,
        config: FeedbackLoopConfig,
        audit: AuditLogger,
        approval: ApprovalGate,
    ):
        self._policy = policy_agent
        self._analyst = analyst_agent
        self._config = config
        self._audit = audit
        self._approval = approval
        self.iteration_history: list[dict[str, Any]] = []
        self.last_result: LoopResult | None = None

    # ------------------------------------------------------------------ #
    # Rate computation & convergence
    # ------------------------------------------------------------------ #

    @staticmethod
    def _fp_rate(validation: ValidationReport) -> float:
        """False-positive rate.

        ``true negatives`` are not carried in the ``ValidationReport`` contract,
        so the fraction of the whole test set that triggered incorrectly is used
        as a conservative proxy for the FP rate.
        """
        if validation.total_samples <= 0:
            return 0.0
        return validation.fp_count / validation.total_samples

    @staticmethod
    def _fn_rate(validation: ValidationReport) -> float:
        """False-negative rate = missed detections among the true positives.

        Denominator is the number of samples that *should* have triggered
        (``tp + fn``). Falls back to the full sample count if that is zero.
        """
        actual_positives = validation.tp_count + validation.fn_count
        if actual_positives > 0:
            return validation.fn_count / actual_positives
        if validation.total_samples > 0:
            return validation.fn_count / validation.total_samples
        return 0.0

    def _is_converged(self, validation: ValidationReport) -> bool:
        """True when both FP and FN rates are within configured thresholds."""
        fp = self._fp_rate(validation)
        fn = self._fn_rate(validation)
        return fp <= self._config.max_fp_rate and fn <= self._config.max_fn_rate

    # ------------------------------------------------------------------ #
    # Main loop
    # ------------------------------------------------------------------ #

    async def run(
        self,
        behavior_report: BehaviorReport,
        test_samples: list[str],
    ) -> DetectionRule:
        """Produce a tuned ``DetectionRule`` for ``behavior_report``.

        Returns the converged rule when FP/FN thresholds are met within the
        iteration budget, otherwise escalates and returns the best-effort rule.
        """
        self.iteration_history = []

        if len(test_samples) < self._config.min_test_samples:
            logger.warning(
                "Feedback loop running with %d test samples (below the "
                "recommended minimum of %d); convergence statistics may be "
                "unreliable.",
                len(test_samples),
                self._config.min_test_samples,
            )
            self._audit.log_message(
                source=AgentRole.POLICY_EXPERT,
                target=AgentRole.THREAT_ANALYST,
                data_contract="FeedbackLoopConfig",
                detail=(
                    f"insufficient_test_samples: {len(test_samples)} < "
                    f"{self._config.min_test_samples}"
                ),
            )

        # Step 1: initial rule draft from the behavior report.
        rule = _as_model(
            await _resolve(self._policy.process(behavior_report.model_dump())),
            DetectionRule,
        )
        self._audit.log_message(
            source=AgentRole.THREAT_ANALYST,
            target=AgentRole.POLICY_EXPERT,
            data_contract="BehaviorReport",
            detail=f"initial rule draft for sample {behavior_report.sample_hash}",
        )

        best_rule = rule
        best_score = float("inf")
        last_fp = 0.0
        last_fn = 0.0
        converged = False

        for iteration in range(1, self._config.max_iterations + 1):
            # Step 2: build the test request for the current rule.
            test_request = _as_model(
                await _resolve(
                    self._policy.create_test_request(rule, test_samples)
                ),
                RuleTestRequest,
            )
            self._audit.log_message(
                source=AgentRole.POLICY_EXPERT,
                target=AgentRole.THREAT_ANALYST,
                data_contract="RuleTestRequest",
                detail=f"iteration {iteration}: test rule {rule.rule_id}",
            )

            # Step 3: analyst replays samples in isolation -> validation report.
            validation = _as_model(
                await _resolve(self._analyst.process(test_request.model_dump())),
                ValidationReport,
            )

            fp_rate = self._fp_rate(validation)
            fn_rate = self._fn_rate(validation)
            last_fp, last_fn = fp_rate, fn_rate
            converged = self._is_converged(validation)

            entry = {
                "iteration": iteration,
                "rule_id": rule.rule_id,
                "tp_count": validation.tp_count,
                "fp_count": validation.fp_count,
                "fn_count": validation.fn_count,
                "total_samples": validation.total_samples,
                "fp_rate": round(fp_rate, 4),
                "fn_rate": round(fn_rate, 4),
                "converged": converged,
            }
            self.iteration_history.append(entry)

            self._audit.log_message(
                source=AgentRole.THREAT_ANALYST,
                target=AgentRole.POLICY_EXPERT,
                data_contract="ValidationReport",
                detail=(
                    f"iteration {iteration}: fp_rate={fp_rate:.4f} "
                    f"fn_rate={fn_rate:.4f} converged={converged}"
                ),
            )

            # Track the best rule seen so far (lowest combined rate).
            score = fp_rate + fn_rate
            if score < best_score:
                best_score = score
                best_rule = rule

            # Record measured results onto the rule.
            rule.fp_rate = fp_rate
            rule.test_result = {
                "iteration": iteration,
                "tp_count": validation.tp_count,
                "fp_count": validation.fp_count,
                "fn_count": validation.fn_count,
                "total_samples": validation.total_samples,
                "fp_rate": fp_rate,
                "fn_rate": fn_rate,
                "edge_cases": validation.edge_cases,
                "missed_behaviors": validation.missed_behaviors,
            }

            # Step 4: converged -> finalize and return.
            if converged:
                rule.confidence = max(rule.confidence, 1.0 - score)
                logger.info(
                    "Feedback loop converged on %s after %d iteration(s): "
                    "fp_rate=%.4f fn_rate=%.4f",
                    rule.rule_id,
                    iteration,
                    fp_rate,
                    fn_rate,
                )
                self.last_result = LoopResult(
                    rule=rule,
                    converged=True,
                    escalated=False,
                    iterations=iteration,
                    final_fp_rate=fp_rate,
                    final_fn_rate=fn_rate,
                    history=list(self.iteration_history),
                )
                return rule

            # Not converged: hand the validation report back for improvement,
            # unless this was the final allowed iteration.
            if iteration < self._config.max_iterations:
                rule = _as_model(
                    await _resolve(
                        self._policy.process(validation.model_dump())
                    ),
                    DetectionRule,
                )
                self._audit.log_message(
                    source=AgentRole.POLICY_EXPERT,
                    target=AgentRole.POLICY_EXPERT,
                    data_contract="DetectionRule",
                    detail=f"refined rule after iteration {iteration}",
                )

        # Step 5: iteration budget exhausted without convergence -> escalate.
        return self._escalate(best_rule, last_fp, last_fn)

    # ------------------------------------------------------------------ #
    # Escalation
    # ------------------------------------------------------------------ #

    def _escalate(
        self,
        best_rule: DetectionRule,
        fp_rate: float,
        fn_rate: float,
    ) -> DetectionRule:
        """Record an escalation and consult the human approval gate.

        The best-effort rule is returned either way; the approval decision is
        recorded in the audit log so a human can decide whether it may proceed.
        """
        reason = (
            f"rule {best_rule.rule_id} did not converge within "
            f"{self._config.max_iterations} iterations "
            f"(fp_rate={fp_rate:.4f} > {self._config.max_fp_rate} or "
            f"fn_rate={fn_rate:.4f} > {self._config.max_fn_rate})"
        )
        logger.warning("Feedback loop escalation: %s", reason)
        self._audit.log_escalation(AgentRole.POLICY_EXPERT, reason)

        approved = self._approval.request_approval(
            AgentRole.POLICY_EXPERT,
            action="accept_non_converged_rule",
            detail=reason,
        )
        self._audit.log_approval(
            AgentRole.POLICY_EXPERT, "accept_non_converged_rule", approved
        )

        best_rule.fp_rate = fp_rate
        best_rule.test_result = {
            **best_rule.test_result,
            "escalated": True,
            "human_approved": approved,
            "final_fp_rate": fp_rate,
            "final_fn_rate": fn_rate,
        }

        self.last_result = LoopResult(
            rule=best_rule,
            converged=False,
            escalated=True,
            iterations=len(self.iteration_history),
            final_fp_rate=fp_rate,
            final_fn_rate=fn_rate,
            history=list(self.iteration_history),
        )
        return best_rule
