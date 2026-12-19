"""Agent 6: Orchestrator - central hub that assigns tasks and builds the final report."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel

from ..governance.approval import ApprovalGate
from ..models.contracts import (
    BehaviorReport,
    ClarificationRequest,
    DetectionRule,
    FinalReport,
    ReverseReport,
    TaskAssignment,
    WebVulnReport,
)
from ..models.enums import AgentRole, Priority, TaskStatus
from .base import BaseAgent

logger = logging.getLogger(__name__)

PIPELINES: dict[str, list[AgentRole]] = {
    "behavior_analysis": [AgentRole.THREAT_ANALYST, AgentRole.POLICY_EXPERT],
    "binary_analysis": [AgentRole.REVERSER, AgentRole.SECURITY_DEV],
    "web_assessment": [AgentRole.WEB_SECURITY],
    "full": [
        AgentRole.THREAT_ANALYST,
        AgentRole.POLICY_EXPERT,
        AgentRole.REVERSER,
        AgentRole.SECURITY_DEV,
        AgentRole.WEB_SECURITY,
    ],
}


class OrchestratorAgent(BaseAgent):
    """Coordinates the specialist agents.

    Agents are injected from outside, keyed by role::

        orch = OrchestratorAgent(agents={AgentRole.REVERSER: ReverserAgent(), ...})
        orch.register_agent(PolicyExpertAgent())
    """

    role = AgentRole.ORCHESTRATOR
    system_prompt = (
        "당신은 보안 분석 오케스트레이터입니다. 여러 전문 에이전트를 조율하여 "
        "효율적으로 분석 작업을 수행하고 종합 보고서를 생성합니다."
    )

    max_clarification_rounds = 2

    def __init__(
        self,
        audit_logger: Any = None,
        agents: dict[AgentRole, BaseAgent] | None = None,
        approval_gate: ApprovalGate | None = None,
    ) -> None:
        super().__init__(audit_logger=audit_logger)
        self._agents: dict[AgentRole, BaseAgent] = dict(agents or {})
        self._approval = approval_gate
        self._assignments: list[TaskAssignment] = []
        self._notes: list[str] = []

    def _output_model(self) -> type:
        return FinalReport

    def register_agent(self, agent: BaseAgent) -> None:
        self._agents[agent.role] = agent

    # ------------------------------------------------------------------ tools

    def get_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "assign_task",
                "description": "전문 에이전트에게 작업을 배분합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "agent": {
                            "type": "string",
                            "enum": [r.value for r in AgentRole if r is not AgentRole.ORCHESTRATOR],
                        },
                        "input_data": {"type": "object"},
                        "priority": {"type": "string", "enum": [p.value for p in Priority]},
                    },
                    "required": ["agent", "input_data"],
                },
            },
            {
                "name": "collect_results",
                "description": "배분한 작업들의 결과를 수집합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "task_ids": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            {
                "name": "generate_report",
                "description": "수집된 결과를 종합하여 최종 보고서를 생성합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "results": {"type": "array", "items": {"type": "object"}},
                        "report_type": {"type": "string"},
                    },
                    "required": ["results"],
                },
            },
        ]

    # --------------------------------------------------------- tool handlers
    #
    # The orchestrator's own tools are auxiliary: the real coordination happens
    # in run_pipeline()/_dispatch(). These handlers record lightweight
    # bookkeeping so the orchestrator can reason about tasks within an LLM loop.

    def _register_tool_handlers(self) -> None:
        self.register_handler("assign_task", self._handle_assign_task)
        self.register_handler("collect_results", self._handle_collect_results)
        self.register_handler("generate_report", self._handle_generate_report)

    def _handle_assign_task(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Record a task assignment and return its identifier."""
        agent = str(tool_input.get("agent", ""))
        task_id = f"task-{uuid.uuid4().hex[:12]}"
        return {
            "task_id": task_id,
            "agent": agent,
            "task_type": str(tool_input.get("task_type", "")),
            "priority": str(tool_input.get("priority", Priority.NORMAL.value)),
            "status": "assigned",
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
        }

    def _handle_collect_results(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Report how many of the requested task results are available."""
        task_ids = tool_input.get("task_ids") or []
        if not isinstance(task_ids, (list, tuple)):
            task_ids = [task_ids]
        known = {a.task_id for a in self._assignments}
        collected = sum(1 for tid in task_ids if tid in known)
        pending = len(task_ids) - collected
        return {
            "collected": collected,
            "pending": pending,
            "results_summary": f"{collected}/{len(task_ids)} task result(s) available",
        }

    def _handle_generate_report(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Record a report-generation request and return its envelope."""
        results = tool_input.get("results") or []
        if not isinstance(results, (list, tuple)):
            results = [results]
        return {
            "report_id": f"report-{uuid.uuid4().hex[:12]}",
            "report_type": str(tool_input.get("report_type", "summary")),
            "sections": ["overview", "findings", "detection_rules", "recommendations"],
            "result_count": len(results),
            "status": "generated",
        }

    # ------------------------------------------------------------ public API

    def create_task_assignment(
        self,
        agent: AgentRole,
        input_data: dict[str, Any],
        priority: Priority = Priority.NORMAL,
        deadline: datetime | None = None,
    ) -> TaskAssignment:
        assignment = TaskAssignment(
            task_id=f"task-{uuid.uuid4().hex[:12]}",
            agent=agent,
            input_data=input_data,
            deadline=deadline,
            priority=priority,
        )
        self._assignments.append(assignment)
        self._audit.log_message(
            self.role,
            agent,
            "TaskAssignment",
            f"{assignment.task_id} priority={priority.value} keys={sorted(input_data)}",
        )
        return assignment

    def aggregate_results(self, results: list[BaseModel]) -> FinalReport:
        report = FinalReport(report_id=f"report-{uuid.uuid4().hex[:12]}")
        extras: list[str] = []

        for result in results:
            if isinstance(result, DetectionRule):
                report.detection_rules.append(result)
            elif isinstance(result, WebVulnReport):
                report.web_vulns.append(result)
            elif isinstance(result, ReverseReport):
                report.reverse_reports.append(result)
            elif isinstance(result, BehaviorReport):
                report.behavior_reports.append(result)
            elif isinstance(result, FinalReport):
                report.detection_rules.extend(result.detection_rules)
                report.web_vulns.extend(result.web_vulns)
                report.reverse_reports.extend(result.reverse_reports)
                report.behavior_reports.extend(result.behavior_reports)
            elif isinstance(result, ClarificationRequest):
                extras.append(f"미해결 질문 [{result.func_id}]: {result.question}")
            else:
                # e.g. SecurityDev's OptimizedSource - FinalReport has no slot for it
                detail = getattr(result, "summary", "") or ""
                extras.append(f"{type(result).__name__}: {detail}".rstrip(": "))

        for note in self._notes:
            if note not in extras:
                extras.append(note)

        vuln_count = sum(len(w.vulns) for w in report.web_vulns)
        lines = [
            f"행위 보고서 {len(report.behavior_reports)}건, "
            f"탐지 룰 {len(report.detection_rules)}건, "
            f"리버싱 보고서 {len(report.reverse_reports)}건, "
            f"웹 점검 보고서 {len(report.web_vulns)}건(발견 항목 {vuln_count}건)"
        ]
        lines.extend(f"- {e}" for e in extras)
        report.summary = "\n".join(lines)
        report.status = TaskStatus.COMPLETED if results else TaskStatus.FAILED

        self._audit.log_message(
            self.role, self.role, "FinalReport", f"{report.report_id}: {lines[0]}"
        )
        return report

