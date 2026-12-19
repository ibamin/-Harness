"""Main MDR harness executor.

Assembles the six agents, the governance components (audit log + human approval
gate) and the detection-rule feedback loop into a single façade. Each public
coroutine drives one agent (or the full orchestrated pipeline) while keeping all
inter-agent activity on a shared audit trail.
"""

from __future__ import annotations

import inspect
import logging
from pathlib import Path
from typing import Any

from anthropic import Anthropic

from .agents import (
    OrchestratorAgent,
    PolicyExpertAgent,
    ReverserAgent,
    SecurityDevAgent,
    ThreatAnalystAgent,
    WebSecurityAgent,
)
from .config import HarnessConfig
from .feedback.loop import FeedbackLoop
from .governance import ApprovalGate, AuditLogger
from .models.contracts import (
    BehaviorReport,
    DetectionRule,
    FinalReport,
    ReverseReport,
    WebVulnReport,
)
from .models.enums import AgentRole

logger = logging.getLogger(__name__)


async def _resolve(value: Any) -> Any:
    """Await ``value`` if it is awaitable, otherwise return it unchanged."""
    if inspect.isawaitable(value):
        return await value
    return value


def _as_model(value: Any, model_cls: type) -> Any:
    """Coerce an agent return value into the expected pydantic contract."""
    if isinstance(value, model_cls):
        return value
    if hasattr(value, "model_dump"):
        return model_cls.model_validate(value.model_dump())
    if isinstance(value, dict):
        return model_cls.model_validate(value)
    raise TypeError(
        f"Expected {model_cls.__name__}, dict, or BaseModel, got {type(value).__name__}"
    )


class WebAssessmentNotApproved(PermissionError):
    """Raised when the human approval gate denies a web assessment."""


class MDRHarness:
    """Top-level orchestration façade for the MDR agent harness."""

    def __init__(
        self,
        config: HarnessConfig | None = None,
        client: Anthropic | None = None,
    ):
        self.config = config or HarnessConfig()
        self._client = client

        # Governance: a single shared audit log and approval gate.
        self.audit = AuditLogger()
        self.approval = ApprovalGate(
            require_approval=self.config.require_human_approval
        )

        agent_cfg = self.config.agent

        # The six specialist agents, all sharing the audit logger and client.
        self.threat_analyst = ThreatAnalystAgent(agent_cfg, self.audit, client)
        self.reverser = ReverserAgent(agent_cfg, self.audit, client)
        self.web_security = WebSecurityAgent(agent_cfg, self.audit, client)
        self.policy_expert = PolicyExpertAgent(agent_cfg, self.audit, client)
        self.security_dev = SecurityDevAgent(agent_cfg, self.audit, client)
        self.orchestrator = OrchestratorAgent(agent_cfg, self.audit, client)

        # Detection-rule feedback loop (Policy Expert <-> Threat Analyst).
        self.feedback_loop = FeedbackLoop(
            policy_agent=self.policy_expert,
            analyst_agent=self.threat_analyst,
            config=self.config.feedback_loop,
            audit=self.audit,
            approval=self.approval,
        )

        # Make the specialist agents available to the orchestrator.
        self._register_agents_with_orchestrator()

    # ------------------------------------------------------------------ #
    # Orchestrator wiring
    # ------------------------------------------------------------------ #

    def _register_agents_with_orchestrator(self) -> None:
        """Register the specialist agents with the orchestrator.

        Supports whichever registration API the orchestrator exposes:
        ``register_agents(mapping)``, ``register_agent(role, agent)``, or a
        plain ``agents`` mapping attribute.
        """
        agents: dict[AgentRole, Any] = {
            AgentRole.THREAT_ANALYST: self.threat_analyst,
            AgentRole.REVERSER: self.reverser,
            AgentRole.WEB_SECURITY: self.web_security,
            AgentRole.POLICY_EXPERT: self.policy_expert,
            AgentRole.SECURITY_DEV: self.security_dev,
        }

        if hasattr(self.orchestrator, "register_agents"):
            self.orchestrator.register_agents(agents)
            return
        if hasattr(self.orchestrator, "register_agent"):
            for _role, agent in agents.items():
                self.orchestrator.register_agent(agent)
            return
        # Fallback: attach / merge a mapping attribute.
        existing = getattr(self.orchestrator, "agents", None)
        if isinstance(existing, dict):
            existing.update(agents)
        else:
            setattr(self.orchestrator, "agents", agents)

    # ------------------------------------------------------------------ #
    # Agent entry points
    # ------------------------------------------------------------------ #

    async def analyze_behavior(
        self,
        sample_hash: str,
        att_ck_ids: list[str] | None = None,
    ) -> BehaviorReport:
        """Run the Threat Analyst on a sample and return its behavior report."""
        input_data: dict[str, Any] = {"sample_hash": sample_hash}
        if att_ck_ids:
            input_data["att_ck_ids"] = att_ck_ids

        result = await _resolve(self.threat_analyst.process(input_data))
        return _as_model(result, BehaviorReport)

    async def generate_detection_rule(
        self,
        behavior_report: BehaviorReport,
        test_samples: list[str] | None = None,
    ) -> DetectionRule:
        """Produce a detection rule for a behavior report.

        With ``test_samples`` the full feedback loop (iterative FP/FN tuning) is
        run; without them the Policy Expert emits a single untested draft rule.
        """
        if test_samples:
            return await self.feedback_loop.run(behavior_report, test_samples)

        logger.info(
            "No test samples provided; generating a single untested draft rule."
        )
        result = await _resolve(
            self.policy_expert.process(behavior_report.model_dump())
        )
        return _as_model(result, DetectionRule)

    async def analyze_binary(
        self,
        binary_path: str,
        purpose: str = "",
    ) -> ReverseReport:
        """Run the Reverser agent on a binary and return its reverse report."""
        input_data = {"binary_path": binary_path, "purpose": purpose}
        result = await _resolve(self.reverser.process(input_data))
        return _as_model(result, ReverseReport)

    async def assess_web(
        self,
        target_url: str,
        scope: str = "",
        auth: dict[str, Any] | None = None,
    ) -> WebVulnReport:
        """Run a scoped web security assessment behind the human approval gate.

        Raises
        ------
        WebAssessmentNotApproved
            If the approval gate denies the assessment.
        """
        approved = self.approval.request_approval(
            AgentRole.WEB_SECURITY,
            action="web_assessment",
            detail=f"target={target_url} scope={scope}",
        )
        self.audit.log_approval(AgentRole.WEB_SECURITY, "web_assessment", approved)

        if not approved:
            raise WebAssessmentNotApproved(
                f"Web assessment of {target_url} was not approved by a human reviewer."
            )

        input_data: dict[str, Any] = {"target_url": target_url, "scope": scope}
        if auth:
            input_data["auth"] = auth

        result = await _resolve(self.web_security.process(input_data))
        return _as_model(result, WebVulnReport)

    async def run_full_pipeline(self, task: dict[str, Any]) -> FinalReport:
        """Run the orchestrated end-to-end pipeline for a task."""
        result = await _resolve(self.orchestrator.run_pipeline(task))
        return _as_model(result, FinalReport)

    # ------------------------------------------------------------------ #
    # Governance
    # ------------------------------------------------------------------ #

    def export_audit_log(self, path: Path | None = None) -> str:
        """Export the shared audit log as JSON (optionally to ``path``)."""
        return self.audit.export(path)
