"""Tests for governance modules."""

from pathlib import Path

from src.governance.audit import AuditLogger
from src.governance.approval import ApprovalGate
from src.governance.sandbox import IsolationLevel, NetworkPolicy, SandboxConfig
from src.models.enums import AgentRole


def test_audit_logger_records_entries(audit_logger):
    audit_logger.log_agent_call(AgentRole.THREAT_ANALYST, "analyzing sample")
    audit_logger.log_message(
        AgentRole.THREAT_ANALYST,
        AgentRole.POLICY_EXPERT,
        "BehaviorReport",
        "sample abc123",
    )
    entries = audit_logger.get_entries()
    assert len(entries) == 2
    assert entries[0]["action"] == "llm_call"
    assert entries[1]["data_contract"] == "BehaviorReport"


def test_audit_logger_export(audit_logger, tmp_path):
    audit_logger.log_agent_call(AgentRole.REVERSER, "decompiling")
    output = audit_logger.export()
    assert "decompiling" in output

    path = tmp_path / "audit.json"
    audit_logger.export(path)
    assert path.exists()


def test_audit_escalation(audit_logger):
    audit_logger.log_escalation(AgentRole.POLICY_EXPERT, "max iterations reached")
    entries = audit_logger.get_entries()
    assert entries[0]["action"] == "escalation"


def test_approval_gate_auto_approve(auto_approve_gate):
    result = auto_approve_gate.request_approval(
        AgentRole.WEB_SECURITY, "web_scan", "scanning test.example.com"
    )
    assert result is True


def test_approval_gate_disabled():
    gate = ApprovalGate(require_approval=False)
    result = gate.request_approval(AgentRole.THREAT_ANALYST, "sandbox_execute")
    assert result is True


def test_sandbox_config_threat_analyst():
    cfg = SandboxConfig.for_threat_analyst()
    assert cfg.isolation == IsolationLevel.VM
    assert cfg.network == NetworkPolicy.ISOLATED
    assert cfg.snapshot_enabled is True
    assert cfg.cpu_cores == 4
    assert cfg.memory_gb == 8


def test_sandbox_config_reverser():
    cfg = SandboxConfig.for_reverser()
    assert cfg.isolation == IsolationLevel.CONTAINER
    assert cfg.network == NetworkPolicy.INTERNAL_ONLY


def test_sandbox_config_web_security():
    cfg = SandboxConfig.for_web_security(["test.example.com"])
    assert cfg.isolation == IsolationLevel.CONTAINER
    assert cfg.network == NetworkPolicy.SCOPED
    assert "test.example.com" in cfg.allowed_hosts


def test_sandbox_config_orchestrator():
    cfg = SandboxConfig.for_orchestrator()
    assert cfg.isolation == IsolationLevel.HOST
    assert cfg.network == NetworkPolicy.FULL
