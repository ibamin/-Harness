"""Main MDR harness executor — Claude Code Agent/Fork edition.

API 호출 없이 동작하는 Prompt-as-Code 오케스트레이션 파사드.

사용 패턴:
    harness = MDRHarness()

    # 1. 프롬프트 준비
    prepared = harness.prepare_analysis(sample_hash="abc123")

    # 2. 외부에서 fork 실행 (Claude Code Agent/Fork)
    response_text = "<fork 응답>"

    # 3. 응답 파싱
    report = harness.parse_analysis(response_text)
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from .agents import (
    PolicyExpertAgent,
    ReverserAgent,
    SecurityDevAgent,
    ThreatAnalystAgent,
    WebSecurityAgent,
)
from .agents.base import PreparedPrompt
from .config import HarnessConfig
from .feedback.loop import FeedbackLoop
from .governance import ApprovalGate, AuditLogger
from .models.contracts import (
    BehaviorReport,
    DetectionRule,
    ReverseReport,
    WebVulnReport,
)
from .models.enums import AgentRole

logger = logging.getLogger(__name__)


class WebAssessmentNotApproved(PermissionError):
    """Human approval gate가 웹 평가를 거부한 경우."""


class MDRHarness:
    """Prompt-as-Code 기반 MDR 에이전트 오케스트레이션 파사드.

    API를 호출하지 않습니다. prepare_*() → fork → parse_*() 패턴을 사용합니다.
    """

    def __init__(self, config: HarnessConfig | None = None):
        self.config = config or HarnessConfig()

        self.audit = AuditLogger()
        self.approval = ApprovalGate(
            require_approval=self.config.require_human_approval
        )

        self.threat_analyst = ThreatAnalystAgent(self.audit)
        self.reverser = ReverserAgent(self.audit)
        self.web_security = WebSecurityAgent(self.audit)
        self.policy_expert = PolicyExpertAgent(self.audit)
        self.security_dev = SecurityDevAgent(self.audit)

        self.feedback_loop = FeedbackLoop(
            policy_agent=self.policy_expert,
            analyst_agent=self.threat_analyst,
            config=self.config.feedback_loop,
            audit=self.audit,
            approval=self.approval,
        )

        self._agents = {
            AgentRole.THREAT_ANALYST: self.threat_analyst,
            AgentRole.REVERSER: self.reverser,
            AgentRole.WEB_SECURITY: self.web_security,
            AgentRole.POLICY_EXPERT: self.policy_expert,
            AgentRole.SECURITY_DEV: self.security_dev,
        }

    # ------------------------------------------------------------------ #
    # Threat Analyst
    # ------------------------------------------------------------------ #

    def prepare_analysis(
        self,
        sample_hash: str,
        att_ck_ids: list[str] | None = None,
    ) -> PreparedPrompt:
        """ThreatAnalyst용 프롬프트를 준비합니다."""
        input_data: dict[str, Any] = {"sample_hash": sample_hash}
        if att_ck_ids:
            input_data["att_ck_ids"] = att_ck_ids
        return self.threat_analyst.prepare(input_data)

    def parse_analysis(self, response_text: str) -> BehaviorReport:
        """ThreatAnalyst fork 응답을 BehaviorReport로 파싱합니다."""
        return self.threat_analyst.parse(response_text)  # type: ignore[return-value]

    # ------------------------------------------------------------------ #
    # Policy Expert (단일 룰 생성)
    # ------------------------------------------------------------------ #

    def prepare_detection_rule(
        self,
        behavior_report: BehaviorReport | dict[str, Any],
        *,
        rule_format: str = "sigma",
    ) -> PreparedPrompt:
        """PolicyExpert용 프롬프트를 준비합니다."""
        if isinstance(behavior_report, BehaviorReport):
            input_data = behavior_report.model_dump()
        else:
            input_data = dict(behavior_report)
        input_data["rule_format"] = rule_format
        return self.policy_expert.prepare(input_data)

    def parse_detection_rule(self, response_text: str) -> DetectionRule:
        """PolicyExpert fork 응답을 DetectionRule로 파싱합니다."""
        return self.policy_expert.parse(response_text)  # type: ignore[return-value]

    # ------------------------------------------------------------------ #
    # Reverser
    # ------------------------------------------------------------------ #

    def prepare_binary_analysis(
        self,
        binary_path: str,
        purpose: str = "",
    ) -> PreparedPrompt:
        """Reverser용 프롬프트를 준비합니다."""
        input_data = {"binary_path": binary_path, "purpose": purpose}
        return self.reverser.prepare(input_data)

    def parse_binary_analysis(self, response_text: str) -> ReverseReport:
        """Reverser fork 응답을 ReverseReport로 파싱합니다."""
        return self.reverser.parse(response_text)  # type: ignore[return-value]

    # ------------------------------------------------------------------ #
    # Web Security
    # ------------------------------------------------------------------ #

    def prepare_web_assessment(
        self,
        target_url: str,
        scope: str = "",
    ) -> PreparedPrompt:
        """WebSecurity용 프롬프트를 준비합니다. 사전에 approval gate를 확인합니다."""
        approved = self.approval.request_approval(
            AgentRole.WEB_SECURITY,
            action="web_assessment",
            detail=f"target={target_url} scope={scope}",
        )
        self.audit.log_approval(AgentRole.WEB_SECURITY, "web_assessment", approved)

        if not approved:
            raise WebAssessmentNotApproved(
                f"Web assessment of {target_url} was not approved."
            )

        input_data: dict[str, Any] = {"target_url": target_url, "scope": scope}
        return self.web_security.prepare(input_data)

    def parse_web_assessment(self, response_text: str) -> WebVulnReport:
        """WebSecurity fork 응답을 WebVulnReport로 파싱합니다."""
        return self.web_security.parse(response_text)  # type: ignore[return-value]

    # ------------------------------------------------------------------ #
    # Security Dev
    # ------------------------------------------------------------------ #

    def prepare_code_cleanup(
        self,
        reverse_report: ReverseReport | dict[str, Any],
    ) -> PreparedPrompt:
        """SecurityDev용 프롬프트를 준비합니다."""
        if isinstance(reverse_report, ReverseReport):
            input_data = reverse_report.model_dump()
        else:
            input_data = dict(reverse_report)
        return self.security_dev.prepare(input_data)

    def parse_code_cleanup(self, response_text: str) -> BaseModel:
        """SecurityDev fork 응답을 파싱합니다."""
        return self.security_dev.parse(response_text)

    # ------------------------------------------------------------------ #
    # Generic prepare/parse
    # ------------------------------------------------------------------ #

    def prepare(
        self,
        agent_role: AgentRole,
        input_data: dict[str, Any],
        *,
        extra_instructions: str = "",
    ) -> PreparedPrompt:
        """범용 prepare — 에이전트 역할로 선택합니다."""
        agent = self._agents.get(agent_role)
        if not agent:
            raise ValueError(f"Unknown agent role: {agent_role}")
        return agent.prepare(input_data, extra_instructions=extra_instructions)

    def parse(self, agent_role: AgentRole, response_text: str) -> BaseModel:
        """범용 parse — 에이전트 역할로 선택합니다."""
        agent = self._agents.get(agent_role)
        if not agent:
            raise ValueError(f"Unknown agent role: {agent_role}")
        return agent.parse(response_text)

    # ------------------------------------------------------------------ #
    # Feedback Loop (prepare/parse 체인)
    # ------------------------------------------------------------------ #

    def prepare_feedback_initial(
        self,
        behavior_report: BehaviorReport | dict[str, Any],
        test_samples: list[dict[str, Any]],
        *,
        rule_format: str = "sigma",
    ) -> PreparedPrompt:
        """피드백 루프 초기 룰 생성 프롬프트를 준비합니다."""
        return self.feedback_loop.prepare_initial(
            behavior_report, test_samples, rule_format=rule_format
        )

    def prepare_feedback_validate(
        self,
        rule: DetectionRule,
        test_samples: list[dict[str, Any]],
    ) -> PreparedPrompt:
        """피드백 루프 검증 프롬프트를 준비합니다."""
        return self.feedback_loop.prepare_validate(rule, test_samples)

    def prepare_feedback_refine(
        self,
        rule: DetectionRule,
        validation_result: dict[str, Any],
    ) -> PreparedPrompt:
        """피드백 루프 개선 프롬프트를 준비합니다."""
        return self.feedback_loop.prepare_refine(rule, validation_result)

    # ------------------------------------------------------------------ #
    # Governance
    # ------------------------------------------------------------------ #

    def export_audit_log(self, path: Path | None = None) -> str:
        return self.audit.export(path)
