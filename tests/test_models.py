"""Tests for data contracts and models."""

from src.models.contracts import (
    BehaviorReport,
    ClarificationRequest,
    DetectionRule,
    FinalReport,
    ReverseReport,
    RuleTestRequest,
    TaskAssignment,
    ValidationReport,
    WebVulnReport,
    VulnFinding,
)
from src.models.enums import AgentRole, Priority, RuleFormat, Severity, TaskStatus


def test_behavior_report_creation(sample_behavior_report):
    report = sample_behavior_report
    assert report.sample_hash.startswith("sha256:")
    assert "T1059.001" in report.att_ck_ids
    assert len(report.processes) == 1
    assert report.processes[0].name == "cmd.exe"


def test_detection_rule_creation(sample_detection_rule):
    rule = sample_detection_rule
    assert rule.rule_id == "MDR-2026-0001"
    assert rule.format == RuleFormat.SIGMA
    assert rule.confidence == 0.85
    assert "selection" in rule.rule_body


def test_validation_report(sample_validation_report):
    vr = sample_validation_report
    assert vr.tp_count == 47
    assert vr.fp_count == 1
    assert vr.fn_count == 2
    fp_rate = vr.fp_count / vr.total_samples if vr.total_samples else 0
    fn_rate = vr.fn_count / vr.total_samples if vr.total_samples else 0
    assert fp_rate == 0.02
    assert fn_rate == 0.04


def test_rule_test_request(sample_rule_test_request):
    req = sample_rule_test_request
    assert req.rule_id == "MDR-2026-0001"
    assert req.format == RuleFormat.SIGMA
    assert len(req.test_samples) == 3


def test_reverse_report():
    report = ReverseReport(
        binary_path="/samples/test.bin",
        decompiled_code="int main() { return 0; }",
        suspicious_logic=["xor-based string decode"],
        summary="Simple binary with obfuscated strings.",
    )
    assert report.binary_path == "/samples/test.bin"
    assert len(report.suspicious_logic) == 1


def test_web_vuln_report():
    report = WebVulnReport(
        target_url="https://test.example.com",
        scope="*.example.com",
        vulns=[
            VulnFinding(
                vuln_type="XSS",
                url="https://test.example.com/search?q=<script>",
                severity=Severity.HIGH,
                description="Reflected XSS in search parameter",
            )
        ],
    )
    assert len(report.vulns) == 1
    assert report.vulns[0].severity == Severity.HIGH


def test_task_assignment():
    task = TaskAssignment(
        task_id="task-001",
        agent=AgentRole.THREAT_ANALYST,
        input_data={"sample_hash": "sha256:abc"},
        priority=Priority.HIGH,
    )
    assert task.agent == AgentRole.THREAT_ANALYST
    assert task.priority == Priority.HIGH


def test_final_report():
    report = FinalReport(
        report_id="report-001",
        summary="Analysis complete.",
        status=TaskStatus.COMPLETED,
    )
    assert report.status == TaskStatus.COMPLETED
    assert report.report_id == "report-001"


def test_clarification_request():
    req = ClarificationRequest(
        func_id="func_0x401000",
        question="What does this XOR loop decode?",
        context="Found in main() at offset 0x401000",
    )
    assert req.func_id == "func_0x401000"
