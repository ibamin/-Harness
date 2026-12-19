"""Data contracts between agents, as defined in the harness architecture."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from .enums import AgentRole, Priority, RuleFormat, Severity, TaskStatus


class ProcessInfo(BaseModel):
    pid: int
    name: str
    parent: str = ""
    cmdline: str = ""


class RegistryAction(BaseModel):
    key: str
    action: str
    value: str = ""


class NetworkActivity(BaseModel):
    dst: str
    protocol: str = "TCP"
    bytes_sent: int = 0
    bytes_recv: int = 0


class FileAction(BaseModel):
    path: str
    action: str


class BehaviorReport(BaseModel):
    """Agent 1 (Threat Analyst) -> Agent 4 (Policy Expert)"""
    sample_hash: str
    att_ck_ids: list[str] = Field(default_factory=list)
    processes: list[ProcessInfo] = Field(default_factory=list)
    registry: list[RegistryAction] = Field(default_factory=list)
    network: list[NetworkActivity] = Field(default_factory=list)
    files: list[FileAction] = Field(default_factory=list)
    summary: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(tz=timezone.utc))


class RuleTestRequest(BaseModel):
    """Agent 4 (Policy Expert) -> Agent 1 (Threat Analyst)"""
    rule_id: str
    rule_body: str
    format: RuleFormat
    test_samples: list[str] = Field(default_factory=list)


class ValidationReport(BaseModel):
    """Agent 1 (Threat Analyst) -> Agent 4 (Policy Expert)"""
    rule_id: str
    tp_count: int = 0
    fp_count: int = 0
    fn_count: int = 0
    total_samples: int = 0
    edge_cases: list[str] = Field(default_factory=list)
    missed_behaviors: list[str] = Field(default_factory=list)
    false_triggers: list[str] = Field(default_factory=list)


class FunctionMapping(BaseModel):
    address: str
    name: str
    decompiled: str = ""
    suspicious: bool = False
    notes: str = ""


class ReverseReport(BaseModel):
    """Agent 2 (Reverser) -> Agent 5 (Security Dev)"""
    binary_path: str
    decompiled_code: str = ""
    func_map: dict[str, FunctionMapping] = Field(default_factory=dict)
    call_graph: dict[str, list[str]] = Field(default_factory=dict)
    suspicious_logic: list[str] = Field(default_factory=list)
    summary: str = ""


class ClarificationRequest(BaseModel):
    """Agent 5 (Security Dev) -> Agent 2 (Reverser)"""
    func_id: str
    question: str
    context: str = ""


class VulnFinding(BaseModel):
    vuln_type: str
    url: str
    severity: Severity
    description: str
    poc: str = ""
    reproduction_path: str = ""


class WebVulnReport(BaseModel):
    """Agent 3 (Web Security) -> Agent 6 (Orchestrator)"""
    target_url: str
    scope: str = ""
    vulns: list[VulnFinding] = Field(default_factory=list)
    scan_duration_sec: float = 0.0
    summary: str = ""


class DetectionRule(BaseModel):
    """Output from Agent 4 (Policy Expert)"""
    rule_id: str
    format: RuleFormat
    att_ck: list[str] = Field(default_factory=list)
    rule_body: str
    confidence: float = 0.0
    fp_rate: float = 0.0
    test_result: dict[str, Any] = Field(default_factory=dict)


class TaskAssignment(BaseModel):
    """Agent 6 (Orchestrator) -> ALL agents"""
    task_id: str
    agent: AgentRole
    input_data: dict[str, Any] = Field(default_factory=dict)
    deadline: datetime | None = None
    priority: Priority = Priority.NORMAL


class FinalReport(BaseModel):
    """Aggregated output from Orchestrator"""
    report_id: str
    detection_rules: list[DetectionRule] = Field(default_factory=list)
    web_vulns: list[WebVulnReport] = Field(default_factory=list)
    reverse_reports: list[ReverseReport] = Field(default_factory=list)
    behavior_reports: list[BehaviorReport] = Field(default_factory=list)
    summary: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(tz=timezone.utc))
    status: TaskStatus = TaskStatus.COMPLETED
