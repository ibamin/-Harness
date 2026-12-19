"""Shared test fixtures for the MDR harness test suite."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.config import AgentConfig, FeedbackLoopConfig, HarnessConfig
from src.governance.audit import AuditLogger
from src.governance.approval import ApprovalGate
from src.models.contracts import (
    BehaviorReport,
    DetectionRule,
    FileAction,
    NetworkActivity,
    ProcessInfo,
    RegistryAction,
    RuleTestRequest,
    ValidationReport,
)
from src.models.enums import RuleFormat


@pytest.fixture
def audit_logger():
    return AuditLogger()


@pytest.fixture
def auto_approve_gate():
    return ApprovalGate(require_approval=True, auto_approve_in_test=True)


@pytest.fixture
def test_config():
    return HarnessConfig(
        feedback_loop=FeedbackLoopConfig(
            max_fp_rate=0.05,
            max_fn_rate=0.03,
            max_iterations=3,
            min_test_samples=5,
        ),
        agent=AgentConfig(model="claude-fable-5-2"),
        require_human_approval=False,
    )


@pytest.fixture
def mock_client():
    client = MagicMock()
    return client


@pytest.fixture
def sample_behavior_report():
    return BehaviorReport(
        sample_hash="sha256:abc123def456",
        att_ck_ids=["T1059.001", "T1547.001"],
        processes=[
            ProcessInfo(pid=1234, name="cmd.exe", parent="explorer.exe", cmdline="cmd /c whoami"),
        ],
        registry=[
            RegistryAction(key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", action="SetValue", value="test.exe"),
        ],
        network=[
            NetworkActivity(dst="192.168.1.100:443", protocol="HTTPS", bytes_sent=2048),
        ],
        files=[
            FileAction(path=r"C:\Temp\payload.dll", action="Create"),
        ],
        summary="Sample exhibits persistence via Run key and C2 communication.",
    )


@pytest.fixture
def sample_detection_rule():
    return DetectionRule(
        rule_id="MDR-2026-0001",
        format=RuleFormat.SIGMA,
        att_ck=["T1059.001"],
        rule_body=(
            "title: Suspicious cmd execution from explorer\n"
            "logsource:\n"
            "  product: windows\n"
            "  service: sysmon\n"
            "detection:\n"
            "  selection:\n"
            "    EventID: 1\n"
            "    ParentImage|endswith: '\\\\explorer.exe'\n"
            "    Image|endswith: '\\\\cmd.exe'\n"
            "  condition: selection"
        ),
        confidence=0.85,
        fp_rate=0.02,
        test_result={"tp": 47, "fp": 1, "fn": 2, "samples_tested": 50},
    )


@pytest.fixture
def sample_validation_report():
    return ValidationReport(
        rule_id="MDR-2026-0001",
        tp_count=47,
        fp_count=1,
        fn_count=2,
        total_samples=50,
        edge_cases=["powershell spawning cmd indirectly"],
        missed_behaviors=["cmd via scheduled task"],
        false_triggers=["legitimate admin script"],
    )


@pytest.fixture
def sample_rule_test_request(sample_detection_rule):
    return RuleTestRequest(
        rule_id=sample_detection_rule.rule_id,
        rule_body=sample_detection_rule.rule_body,
        format=sample_detection_rule.format,
        test_samples=["sample_001", "sample_002", "sample_003"],
    )
