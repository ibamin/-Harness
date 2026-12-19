"""FP/FN 피드백 루프 — Claude Code Agent/Fork edition.

API를 호출하지 않습니다. prepare_*() / parse_*() 메서드로 프롬프트를 생성하고
fork 응답을 파싱합니다. 실제 fork 호출은 호출 측(harness 또는 사용자)이 수행합니다.

사용 패턴:
    loop = FeedbackLoop(policy_agent, analyst_agent, config, audit, approval)

    # Step 1: 초기 룰 생성
    prompt = loop.prepare_initial(behavior_report, test_samples)
    response = "<fork 실행>"
    rule = loop.parse_rule(response)

    # Step 2: 검증
    prompt = loop.prepare_validate(rule, test_samples)
    response = "<fork 실행>"
    validation = loop.parse_validation(response)

    # Step 3: 수렴 확인 → 미수렴 시 개선
    if not loop.check_convergence(validation):
        prompt = loop.prepare_refine(rule, validation.model_dump())
        response = "<fork 실행>"
        rule = loop.parse_rule(response)
        # Step 2로 반복
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from ..agents.base import PreparedPrompt
from ..config import FeedbackLoopConfig
from ..governance.approval import ApprovalGate
from ..governance.audit import AuditLogger
from ..models.contracts import (
    BehaviorReport,
    DetectionRule,
    ValidationReport,
)
from ..models.enums import AgentRole
from ..output_parser import parse_and_validate

logger = logging.getLogger(__name__)


@dataclass
class LoopResult:
    """완료된 피드백 루프의 요약."""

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


class FeedbackLoop:
    """PolicyExpert ↔ ThreatAnalyst 간 FP/FN 피드백 루프.

    prepare_*() / parse_*() 패턴으로 동작합니다. API를 호출하지 않습니다.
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
        self._current_iteration: int = 0

    # ------------------------------------------------------------------ #
    # Rate computation & convergence
    # ------------------------------------------------------------------ #

    @staticmethod
    def fp_rate(validation: ValidationReport) -> float:
        if validation.total_samples <= 0:
            return 0.0
        return validation.fp_count / validation.total_samples

    @staticmethod
    def fn_rate(validation: ValidationReport) -> float:
        actual_positives = validation.tp_count + validation.fn_count
        if actual_positives > 0:
            return validation.fn_count / actual_positives
        if validation.total_samples > 0:
            return validation.fn_count / validation.total_samples
        return 0.0

    def check_convergence(self, validation: ValidationReport) -> bool:
        """FP/FN 임계값 이내인지 확인합니다."""
        fp = self.fp_rate(validation)
        fn = self.fn_rate(validation)
        return fp <= self._config.max_fp_rate and fn <= self._config.max_fn_rate

    @property
    def max_iterations(self) -> int:
        return self._config.max_iterations

    @property
    def current_iteration(self) -> int:
        return self._current_iteration

    # ------------------------------------------------------------------ #
    # Prepare methods — fork용 프롬프트 생성
    # ------------------------------------------------------------------ #

    def prepare_initial(
        self,
        behavior_report: BehaviorReport | dict[str, Any],
        test_samples: list[dict[str, Any]],
        *,
        rule_format: str = "sigma",
    ) -> PreparedPrompt:
        """Step 1: 초기 룰 생성 프롬프트 (PolicyExpert)."""
        self.iteration_history = []
        self._current_iteration = 0

        if isinstance(behavior_report, BehaviorReport):
            input_data = behavior_report.model_dump()
        else:
            input_data = dict(behavior_report)
        input_data["rule_format"] = rule_format
        input_data["test_samples_summary"] = f"{len(test_samples)} samples provided"

        self._audit.log_message(
            source=AgentRole.THREAT_ANALYST,
            target=AgentRole.POLICY_EXPERT,
            data_contract="BehaviorReport",
            detail="feedback loop: initial rule generation",
        )

        return self._policy.prepare(
            input_data,
            extra_instructions=(
                "이 룰은 FP/FN 피드백 루프의 초기 버전입니다. "
                "가능한 한 정밀한 조건을 작성하되, 주요 행위를 놓치지 않도록 하세요."
            ),
        )

    def prepare_validate(
        self,
        rule: DetectionRule,
        test_samples: list[dict[str, Any]],
    ) -> PreparedPrompt:
        """Step 2: 검증 프롬프트 (ThreatAnalyst)."""
        self._current_iteration += 1

        input_data = {
            "task": "rule_validation",
            "rule": rule.model_dump(),
            "test_samples": test_samples,
            "iteration": self._current_iteration,
        }

        self._audit.log_message(
            source=AgentRole.POLICY_EXPERT,
            target=AgentRole.THREAT_ANALYST,
            data_contract="RuleTestRequest",
            detail=f"iteration {self._current_iteration}: validate rule {rule.rule_id}",
        )

        return self._analyst.prepare(
            input_data,
            extra_instructions=(
                "각 test sample에 대해 룰이 매칭되는지 확인하세요. "
                "tp_count, fp_count, fn_count, total_samples를 정확히 계산하세요. "
                "missed_behaviors에는 FN의 원인을, edge_cases에는 FP의 원인을 기록하세요. "
                "출력은 ValidationReport JSON 형식입니다."
            ),
        )

    def prepare_refine(
        self,
        rule: DetectionRule,
        validation_result: dict[str, Any],
    ) -> PreparedPrompt:
        """Step 3: 개선 프롬프트 (PolicyExpert)."""
        input_data = {
            "task": "rule_refinement",
            "current_rule": rule.model_dump(),
            "validation_result": validation_result,
            "iteration": self._current_iteration,
            "thresholds": {
                "max_fp_rate": self._config.max_fp_rate,
                "max_fn_rate": self._config.max_fn_rate,
            },
        }

        self._audit.log_message(
            source=AgentRole.THREAT_ANALYST,
            target=AgentRole.POLICY_EXPERT,
            data_contract="ValidationReport",
            detail=f"iteration {self._current_iteration}: refine rule",
        )

        return self._policy.prepare(
            input_data,
            extra_instructions=(
                "검증 결과를 분석하고 룰을 개선하세요. "
                "FP가 높으면 필터 조건을 추가하고, FN이 높으면 탐지 범위를 확장하세요. "
                "출력은 개선된 DetectionRule JSON 형식입니다."
            ),
        )

    # ------------------------------------------------------------------ #
    # Parse methods — fork 응답 파싱
    # ------------------------------------------------------------------ #

    def parse_rule(self, response_text: str) -> DetectionRule:
        """PolicyExpert fork 응답을 DetectionRule로 파싱합니다."""
        return self._policy.parse(response_text)  # type: ignore[return-value]

    def parse_validation(self, response_text: str) -> ValidationReport:
        """ThreatAnalyst fork 응답을 ValidationReport로 파싱합니다."""
        return parse_and_validate(response_text, ValidationReport)

    # ------------------------------------------------------------------ #
    # Iteration tracking
    # ------------------------------------------------------------------ #

    def record_iteration(
        self,
        rule: DetectionRule,
        validation: ValidationReport,
    ) -> dict[str, Any]:
        """반복 결과를 기록하고 반환합니다."""
        fp = self.fp_rate(validation)
        fn = self.fn_rate(validation)
        converged = self.check_convergence(validation)

        entry = {
            "iteration": self._current_iteration,
            "rule_id": rule.rule_id,
            "tp_count": validation.tp_count,
            "fp_count": validation.fp_count,
            "fn_count": validation.fn_count,
            "total_samples": validation.total_samples,
            "fp_rate": round(fp, 4),
            "fn_rate": round(fn, 4),
            "converged": converged,
        }
        self.iteration_history.append(entry)

        self._audit.log_message(
            source=AgentRole.THREAT_ANALYST,
            target=AgentRole.POLICY_EXPERT,
            data_contract="ValidationReport",
            detail=(
                f"iteration {self._current_iteration}: fp_rate={fp:.4f} "
                f"fn_rate={fn:.4f} converged={converged}"
            ),
        )

        rule.fp_rate = fp
        rule.test_result = {
            "iteration": self._current_iteration,
            "tp_count": validation.tp_count,
            "fp_count": validation.fp_count,
            "fn_count": validation.fn_count,
            "total_samples": validation.total_samples,
            "fp_rate": fp,
            "fn_rate": fn,
            "edge_cases": validation.edge_cases,
            "missed_behaviors": validation.missed_behaviors,
        }

        if converged:
            score = fp + fn
            rule.confidence = max(rule.confidence, 1.0 - score)
            self.last_result = LoopResult(
                rule=rule,
                converged=True,
                escalated=False,
                iterations=self._current_iteration,
                final_fp_rate=fp,
                final_fn_rate=fn,
                history=list(self.iteration_history),
            )

        return entry

    def should_continue(self) -> bool:
        """추가 반복이 필요한지 확인합니다."""
        if not self.iteration_history:
            return True
        last = self.iteration_history[-1]
        if last["converged"]:
            return False
        return self._current_iteration < self._config.max_iterations

    def escalate(self, best_rule: DetectionRule) -> DetectionRule:
        """반복 예산 소진 시 에스컬레이션합니다."""
        last = self.iteration_history[-1] if self.iteration_history else {}
        fp = last.get("fp_rate", 0.0)
        fn = last.get("fn_rate", 0.0)

        reason = (
            f"rule {best_rule.rule_id} did not converge within "
            f"{self._config.max_iterations} iterations "
            f"(fp_rate={fp:.4f} fn_rate={fn:.4f})"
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

        best_rule.test_result = {
            **best_rule.test_result,
            "escalated": True,
            "human_approved": approved,
        }

        self.last_result = LoopResult(
            rule=best_rule,
            converged=False,
            escalated=True,
            iterations=self._current_iteration,
            final_fp_rate=fp,
            final_fn_rate=fn,
            history=list(self.iteration_history),
        )
        return best_rule
