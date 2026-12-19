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
        *args: Any,
        agents: dict[AgentRole, BaseAgent] | None = None,
        approval_gate: ApprovalGate | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._agents: dict[AgentRole, BaseAgent] = dict(agents or {})
        self._approval = approval_gate
        self._assignments: list[TaskAssignment] = []
        self._notes: list[str] = []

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

    # ---------------------------------------------------------------- process

    async def process(self, input_data: dict[str, Any]) -> FinalReport:
        if "task_type" not in input_data:
            raise ValueError("OrchestratorAgent.process() expects 'task_type' in input_data")

        report = await self.run_pipeline(input_data)

        if self._approval is not None:
            approved = self._approval.request_approval(
                self.role, "final_report_generation", f"report_id={report.report_id}"
            )
            self._audit.log_approval(self.role, "final_report_generation", approved)
            if not approved:
                report.status = TaskStatus.ESCALATED
                report.summary += "\n[보류] 최종 보고서가 승인되지 않아 사람의 검토가 필요합니다."
                return report

        report.summary = self._write_summary(report)
        return report

    # --------------------------------------------------------------- pipeline

    async def run_pipeline(self, task: dict[str, Any]) -> FinalReport:
        task_type = task.get("task_type")
        if task_type not in PIPELINES:
            raise ValueError(
                f"Unknown task_type {task_type!r}; expected one of {sorted(PIPELINES)}"
            )
        missing = [r for r in PIPELINES[task_type] if r not in self._agents]
        if missing:
            raise ValueError(f"Agents not registered for {task_type!r}: {[str(m) for m in missing]}")

        priority = Priority(task.get("priority", Priority.NORMAL))
        payload = {k: v for k, v in task.items() if k not in ("task_type", "priority")}
        self._notes = []
        results: list[BaseModel] = []
        failed = False

        stages = {
            "behavior_analysis": [self._run_behavior],
            "binary_analysis": [self._run_binary],
            "web_assessment": [self._run_web],
            "full": [self._run_behavior, self._run_binary, self._run_web],
        }[task_type]

        for stage in stages:
            try:
                results.extend(await stage(payload, priority))
            except Exception as exc:  # one failed stage must not discard the others
                failed = True
                logger.exception("pipeline stage %s failed", stage.__name__)
                self._notes.append(f"{stage.__name__} 실패: {exc}")
                self._audit.log_escalation(self.role, f"{stage.__name__} failed: {exc}")

        report = self.aggregate_results(results)
        if failed:
            report.status = TaskStatus.FAILED if not results else TaskStatus.ESCALATED
        return report

    async def _run_behavior(self, payload: dict[str, Any], priority: Priority) -> list[BaseModel]:
        """Threat Analyst -> Policy Expert."""
        behavior = await self._dispatch(AgentRole.THREAT_ANALYST, payload, priority)
        results: list[BaseModel] = [behavior]
        if isinstance(behavior, BehaviorReport):
            policy_input = behavior.model_dump(mode="json")
            if "format" in payload:
                policy_input["format"] = payload["format"]
            results.append(await self._dispatch(AgentRole.POLICY_EXPERT, policy_input, priority))
        else:
            self._notes.append(
                f"행위분석 결과가 BehaviorReport가 아니어서({type(behavior).__name__}) 룰 생성을 건너뜀"
            )
        return results

    async def _run_binary(self, payload: dict[str, Any], priority: Priority) -> list[BaseModel]:
        """Reverser -> Security Dev, with a bounded clarification loop."""
        reverse = await self._dispatch(AgentRole.REVERSER, payload, priority)
        results: list[BaseModel] = [reverse]
        if not isinstance(reverse, ReverseReport):
            self._notes.append(
                f"리버싱 결과가 ReverseReport가 아니어서({type(reverse).__name__}) 소스 정리를 건너뜀"
            )
            return results

        clarifications: list[str] = []
        for round_no in range(self.max_clarification_rounds + 1):
            dev_input = reverse.model_dump(mode="json")
            if clarifications:
                dev_input["clarifications"] = clarifications
            dev_out = await self._dispatch(AgentRole.SECURITY_DEV, dev_input, priority)

            if not isinstance(dev_out, ClarificationRequest):
                results.append(dev_out)
                break
            if round_no == self.max_clarification_rounds:
                self._notes.append(
                    f"미해결 질문 [{dev_out.func_id}]: {dev_out.question} (분석가 확인 필요)"
                )
                self._audit.log_escalation(
                    self.role, f"unresolved clarification for {dev_out.func_id}"
                )
                results.append(dev_out)
                break

            # Route the question back to the Reverser and retry with its updated report.
            updated = await self._dispatch(
                AgentRole.REVERSER,
                {**payload, "clarification": dev_out.model_dump(mode="json")},
                priority,
            )
            if isinstance(updated, ReverseReport):
                reverse = updated
                results[0] = reverse
                answer = updated.func_map.get(dev_out.func_id)
                clarifications.append(
                    f"{dev_out.func_id}: {dev_out.question} -> "
                    f"{(answer.notes if answer and answer.notes else updated.summary)}"
                )
            else:
                clarifications.append(f"{dev_out.func_id}: {dev_out.question} -> {updated}")
        return results

    async def _run_web(self, payload: dict[str, Any], priority: Priority) -> list[BaseModel]:
        """Web Security -> collect."""
        return [await self._dispatch(AgentRole.WEB_SECURITY, payload, priority)]

    async def _dispatch(
        self, role: AgentRole, input_data: dict[str, Any], priority: Priority
    ) -> BaseModel:
        assignment = self.create_task_assignment(role, input_data, priority)
        result = await self._agents[role].process(assignment.input_data)
        self._audit.log_message(
            role, self.role, type(result).__name__, f"task {assignment.task_id} completed"
        )
        return result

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

    # ---------------------------------------------------------------- helpers

    def _write_summary(self, report: FinalReport) -> str:
        """LLM-written executive summary; falls back to the deterministic one."""
        digest = {
            "status": report.status.value,
            "behavior": [
                {"sample": b.sample_hash, "att_ck": b.att_ck_ids, "summary": b.summary}
                for b in report.behavior_reports
            ],
            "rules": [
                {
                    "rule_id": r.rule_id,
                    "format": r.format.value,
                    "att_ck": r.att_ck,
                    "confidence": r.confidence,
                    "fp_rate": r.fp_rate,
                }
                for r in report.detection_rules
            ],
            "reverse": [
                {"binary": r.binary_path, "summary": r.summary, "flags": r.suspicious_logic}
                for r in report.reverse_reports
            ],
            "web": [
                {
                    "target": w.target_url,
                    "summary": w.summary,
                    "findings": [
                        {"type": v.vuln_type, "severity": v.severity.value, "url": v.url}
                        for v in w.vulns
                    ],
                }
                for w in report.web_vulns
            ],
            "notes": report.summary,
        }
        prompt = (
            "다음 분석 결과를 SOC 분석가와 고객이 읽을 종합 요약으로 작성하세요. "
            "핵심 발견, 생성된 탐지 룰의 ATT&CK 커버리지, 권장 후속 조치, 미해결 사항을 포함합니다.\n\n"
            f"```json\n{_to_json(digest)}\n```\n\n"
            '## 출력 형식 (JSON만 출력)\n{"summary": "<종합 요약>"}'
        )
        try:
            text, _ = self._run_agentic_loop([{"role": "user", "content": prompt}])
            data = self._parse_json_response(text)
            summary = str(data.get("summary", "")).strip() if isinstance(data, dict) else ""
        except Exception as exc:
            logger.warning("summary generation failed, using deterministic summary: %s", exc)
            summary = ""
        return summary or report.summary


def _to_json(data: Any) -> str:
    import json

    return json.dumps(data, ensure_ascii=False, indent=2, default=str)
