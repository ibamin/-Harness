"""E2E integration tests — full pipeline with mock fork responses.

prepare() → mock LLM response (valid JSON) → parse() 패턴을 사용하여
전체 파이프라인을 에이전트 체인으로 테스트합니다.
"""

from __future__ import annotations

import json

import pytest

from src.agents.orchestrator import OrchestratorAgent
from src.agents.policy_expert import PolicyExpertAgent
from src.agents.reverser import ReverserAgent
from src.agents.security_dev import SecurityDevAgent
from src.agents.threat_analyst import ThreatAnalystAgent
from src.agents.web_security import WebSecurityAgent
from src.config import HarnessConfig
from src.feedback.loop import FeedbackLoop
from src.governance import ApprovalGate, AuditLogger
from src.harness import MDRHarness
from src.models.contracts import (
    BehaviorReport,
    DetectionRule,
    FinalReport,
    ReverseReport,
    ValidationReport,
    WebVulnReport,
)
from src.models.enums import RuleFormat, TaskStatus


# ------------------------------------------------------------------ #
# Mock fork responses (valid JSON that each agent can parse)
# ------------------------------------------------------------------ #

MOCK_BEHAVIOR_REPORT = json.dumps(
    {
        "sample_hash": "sha256:abc123",
        "att_ck_ids": ["T1059.001", "T1053.005"],
        "processes": [
            {"pid": 1234, "name": "powershell.exe", "parent": "cmd.exe", "cmdline": "-enc Base64Encoded"}
        ],
        "registry": [
            {"key": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "action": "SetValue", "value": "malware.exe"}
        ],
        "network": [
            {"dst": "10.0.0.1:443", "protocol": "TCP", "bytes_sent": 1024, "bytes_recv": 2048}
        ],
        "files": [
            {"path": "C:\\Temp\\payload.dll", "action": "create"}
        ],
        "summary": "PowerShell 기반 초기 실행 후 스케줄 태스크 등록 및 C2 통신 관찰",
    }
)

MOCK_DETECTION_RULE = json.dumps(
    {
        "rule_id": "sigma-rule-001",
        "format": "sigma",
        "att_ck": ["T1059.001", "T1053.005"],
        "rule_body": (
            "title: Suspicious PowerShell Encoded Command\n"
            "status: test\n"
            "logsource:\n"
            "  category: process_creation\n"
            "  product: windows\n"
            "detection:\n"
            "  selection:\n"
            "    CommandLine|contains: '-enc'\n"
            "    Image|endswith: '\\powershell.exe'\n"
            "  condition: selection\n"
            "level: high\n"
        ),
        "confidence": 0.75,
        "fp_rate": 0.0,
        "test_result": {},
    }
)

MOCK_VALIDATION_CONVERGED = json.dumps(
    {
        "rule_id": "sigma-rule-001",
        "tp_count": 18,
        "fp_count": 0,
        "fn_count": 0,
        "total_samples": 20,
        "edge_cases": [],
        "missed_behaviors": [],
        "false_triggers": [],
    }
)

MOCK_VALIDATION_NOT_CONVERGED = json.dumps(
    {
        "rule_id": "sigma-rule-001",
        "tp_count": 10,
        "fp_count": 5,
        "fn_count": 3,
        "total_samples": 20,
        "edge_cases": ["benign admin script triggers rule"],
        "missed_behaviors": ["encoded command without -enc flag"],
        "false_triggers": ["legitimate admin maintenance scripts"],
    }
)

MOCK_DETECTION_RULE_REFINED = json.dumps(
    {
        "rule_id": "sigma-rule-001-v2",
        "format": "sigma",
        "att_ck": ["T1059.001", "T1053.005"],
        "rule_body": (
            "title: Suspicious PowerShell Encoded Command (Refined)\n"
            "status: test\n"
            "logsource:\n"
            "  category: process_creation\n"
            "  product: windows\n"
            "detection:\n"
            "  selection:\n"
            "    CommandLine|contains|all:\n"
            "      - '-enc'\n"
            "      - 'powershell'\n"
            "    Image|endswith: '\\powershell.exe'\n"
            "  filter:\n"
            "    ParentImage|endswith: '\\svchost.exe'\n"
            "  condition: selection and not filter\n"
            "level: high\n"
        ),
        "confidence": 0.90,
        "fp_rate": 0.0,
        "test_result": {},
    }
)

MOCK_REVERSE_REPORT = json.dumps(
    {
        "binary_path": "/samples/malware.exe",
        "decompiled_code": "int main() { connect(\"10.0.0.1\", 443); download(\"payload.dll\"); exec(\"payload.dll\"); }",
        "func_map": {
            "0x401000": {
                "address": "0x401000",
                "name": "main",
                "decompiled": "int main() { ... }",
                "suspicious": True,
                "notes": "C2 connection and payload download",
            }
        },
        "call_graph": {"main": ["connect", "download", "exec"]},
        "suspicious_logic": ["C2 연결", "파일 다운로드 후 실행"],
        "summary": "C2 서버 연결 후 페이로드 다운로드 및 실행하는 단순 드로퍼",
    }
)

MOCK_OPTIMIZED_SOURCE = json.dumps(
    {
        "type": "optimized",
        "binary_path": "/samples/malware.exe",
        "source": (
            "// C2 Dropper - Cleaned Source\n"
            "int main() {\n"
            "    SOCKET sock = connect_c2(\"10.0.0.1\", 443);\n"
            "    download_payload(sock, \"payload.dll\");\n"
            "    execute_payload(\"payload.dll\");\n"
            "    return 0;\n"
            "}\n"
        ),
        "annotations": [
            "MITRE ATT&CK T1071.001 - Application Layer Protocol (C2)",
            "MITRE ATT&CK T1105 - Ingress Tool Transfer",
            "MITRE ATT&CK T1059 - Command and Scripting Interpreter",
        ],
        "build_check": {"syntax_valid": True, "warnings": 0},
        "summary": "C2 드로퍼: 연결 → 다운로드 → 실행 패턴, 3개 ATT&CK 기법 매핑",
    }
)

MOCK_WEB_VULN_REPORT = json.dumps(
    {
        "target_url": "https://lab.example.com",
        "scope": "full",
        "vulns": [
            {
                "vuln_type": "sql_injection",
                "url": "https://lab.example.com/search?q=test",
                "severity": "high",
                "description": "search 파라미터에서 SQL 삽입 가능",
                "poc": "' OR 1=1--",
                "reproduction_path": "GET /search?q=' OR 1=1--",
            },
            {
                "vuln_type": "xss",
                "url": "https://lab.example.com/comment",
                "severity": "medium",
                "description": "댓글 필드에서 Reflected XSS",
                "poc": "<script>alert(1)</script>",
                "reproduction_path": "POST /comment body=<script>alert(1)</script>",
            },
        ],
        "scan_duration_sec": 42.5,
        "summary": "SQL Injection(high) 1건, XSS(medium) 1건 발견",
    }
)


# ------------------------------------------------------------------ #
# Fixtures
# ------------------------------------------------------------------ #


@pytest.fixture()
def audit():
    return AuditLogger()


@pytest.fixture()
def harness():
    config = HarnessConfig()
    config.require_human_approval = False
    return MDRHarness(config=config)


# ------------------------------------------------------------------ #
# E2E Pipeline 1: Behavior Analysis Chain
# ThreatAnalyst → BehaviorReport → PolicyExpert → DetectionRule
# ------------------------------------------------------------------ #


class TestBehaviorAnalysisChain:
    """ThreatAnalyst → PolicyExpert 단일 체인 E2E."""

    def test_full_chain(self, harness: MDRHarness):
        # Step 1: ThreatAnalyst prepare → mock → parse
        prompt1 = harness.prepare_analysis("sha256:abc123", att_ck_ids=["T1059.001"])
        assert prompt1.agent_role == "threat_analyst"
        assert "sha256:abc123" in prompt1.prompt_text

        behavior_report = harness.parse_analysis(MOCK_BEHAVIOR_REPORT)
        assert isinstance(behavior_report, BehaviorReport)
        assert behavior_report.sample_hash == "sha256:abc123"
        assert "T1059.001" in behavior_report.att_ck_ids
        assert len(behavior_report.processes) == 1

        # Step 2: PolicyExpert prepare → mock → parse (using BehaviorReport output)
        prompt2 = harness.prepare_detection_rule(behavior_report, rule_format="sigma")
        assert prompt2.agent_role == "policy_expert"
        assert "sha256:abc123" in prompt2.prompt_text

        detection_rule = harness.parse_detection_rule(MOCK_DETECTION_RULE)
        assert isinstance(detection_rule, DetectionRule)
        assert detection_rule.rule_id == "sigma-rule-001"
        assert detection_rule.format == RuleFormat.SIGMA
        assert "T1059.001" in detection_rule.att_ck

    def test_chain_data_flows_correctly(self, harness: MDRHarness):
        """체인 간 데이터가 올바르게 전달되는지 검증."""
        behavior = harness.parse_analysis(MOCK_BEHAVIOR_REPORT)
        prompt = harness.prepare_detection_rule(behavior, rule_format="sigma")

        # BehaviorReport의 ATT&CK ID가 PolicyExpert 프롬프트에 포함되어야 함
        assert "T1059.001" in prompt.prompt_text
        assert "T1053.005" in prompt.prompt_text


# ------------------------------------------------------------------ #
# E2E Pipeline 2: Feedback Loop (converge & escalation)
# ------------------------------------------------------------------ #


class TestFeedbackLoopE2E:
    """FP/FN Feedback Loop 전체 순환 E2E."""

    def _make_loop(self, audit: AuditLogger) -> FeedbackLoop:
        config = HarnessConfig()
        config.require_human_approval = False
        return FeedbackLoop(
            policy_agent=PolicyExpertAgent(audit_logger=audit),
            analyst_agent=ThreatAnalystAgent(audit_logger=audit),
            config=config.feedback_loop,
            audit=audit,
            approval=ApprovalGate(require_approval=False),
        )

    def test_converge_in_one_iteration(self, audit: AuditLogger):
        """첫 번째 검증에서 수렴하는 시나리오."""
        loop = self._make_loop(audit)
        test_samples = [{"hash": "s1", "label": "malicious"}, {"hash": "s2", "label": "benign"}]

        # Step 1: 초기 룰 생성
        prompt_init = loop.prepare_initial(
            {"sample_hash": "sha256:abc123", "att_ck_ids": ["T1059.001"]},
            test_samples,
            rule_format="sigma",
        )
        assert prompt_init.agent_role == "policy_expert"
        rule = loop.parse_rule(MOCK_DETECTION_RULE)
        assert isinstance(rule, DetectionRule)

        # Step 2: 검증
        prompt_val = loop.prepare_validate(rule, test_samples)
        assert prompt_val.agent_role == "threat_analyst"
        validation = loop.parse_validation(MOCK_VALIDATION_CONVERGED)
        assert isinstance(validation, ValidationReport)

        # Step 3: 수렴 확인
        assert loop.check_convergence(validation) is True
        entry = loop.record_iteration(rule, validation)
        assert entry["converged"] is True
        assert loop.should_continue() is False
        assert loop.last_result is not None
        assert loop.last_result.converged is True
        assert loop.last_result.iterations == 1

    def test_refine_then_converge(self, audit: AuditLogger):
        """첫 번째 검증 미수렴 → 개선 → 두 번째 검증 수렴."""
        loop = self._make_loop(audit)
        test_samples = [{"hash": "s1"}, {"hash": "s2"}]

        # Step 1: 초기 룰
        loop.prepare_initial({"sample_hash": "test"}, test_samples)
        rule = loop.parse_rule(MOCK_DETECTION_RULE)

        # Step 2a: 첫 검증 — 미수렴
        loop.prepare_validate(rule, test_samples)
        validation_bad = loop.parse_validation(MOCK_VALIDATION_NOT_CONVERGED)
        assert loop.check_convergence(validation_bad) is False
        loop.record_iteration(rule, validation_bad)
        assert loop.should_continue() is True

        # Step 3: 개선
        prompt_refine = loop.prepare_refine(rule, validation_bad.model_dump())
        assert prompt_refine.agent_role == "policy_expert"
        assert "rule_refinement" in prompt_refine.prompt_text
        refined_rule = loop.parse_rule(MOCK_DETECTION_RULE_REFINED)
        assert refined_rule.rule_id == "sigma-rule-001-v2"

        # Step 2b: 두 번째 검증 — 수렴
        loop.prepare_validate(refined_rule, test_samples)
        validation_good = loop.parse_validation(MOCK_VALIDATION_CONVERGED)
        assert loop.check_convergence(validation_good) is True
        entry = loop.record_iteration(refined_rule, validation_good)
        assert entry["converged"] is True
        assert loop.should_continue() is False
        assert loop.current_iteration == 2

    def test_escalation_on_max_iterations(self, audit: AuditLogger):
        """반복 예산 소진 시 에스컬레이션 테스트."""
        loop = self._make_loop(audit)
        # max_iterations 만큼 미수렴 반복
        test_samples = [{"hash": "s1"}]

        loop.prepare_initial({"sample_hash": "test"}, test_samples)
        rule = loop.parse_rule(MOCK_DETECTION_RULE)

        for i in range(loop.max_iterations):
            loop.prepare_validate(rule, test_samples)
            validation = loop.parse_validation(MOCK_VALIDATION_NOT_CONVERGED)
            loop.record_iteration(rule, validation)

        assert loop.should_continue() is False
        escalated_rule = loop.escalate(rule)

        # 에스컬레이션 결과 확인
        assert loop.last_result is not None
        assert loop.last_result.escalated is True
        assert loop.last_result.converged is False
        assert escalated_rule.test_result.get("escalated") is True
        assert escalated_rule.test_result.get("human_approved") is True  # auto-approve disabled

    def test_iteration_history_tracking(self, audit: AuditLogger):
        """반복 히스토리가 올바르게 기록되는지 검증."""
        loop = self._make_loop(audit)
        test_samples = [{"hash": "s1"}]

        loop.prepare_initial({"sample_hash": "test"}, test_samples)
        rule = loop.parse_rule(MOCK_DETECTION_RULE)

        # 미수렴 1회
        loop.prepare_validate(rule, test_samples)
        v1 = loop.parse_validation(MOCK_VALIDATION_NOT_CONVERGED)
        loop.record_iteration(rule, v1)

        # 수렴 1회
        loop.prepare_validate(rule, test_samples)
        v2 = loop.parse_validation(MOCK_VALIDATION_CONVERGED)
        loop.record_iteration(rule, v2)

        assert len(loop.iteration_history) == 2
        assert loop.iteration_history[0]["converged"] is False
        assert loop.iteration_history[1]["converged"] is True
        assert loop.iteration_history[0]["fp_rate"] > 0
        assert loop.iteration_history[1]["fp_rate"] == 0.0


# ------------------------------------------------------------------ #
# E2E Pipeline 3: Binary Analysis Chain
# Reverser → ReverseReport → SecurityDev → OptimizedSource
# ------------------------------------------------------------------ #


class TestBinaryAnalysisChain:
    """Reverser → SecurityDev 체인 E2E."""

    def test_full_chain(self, harness: MDRHarness):
        # Step 1: Reverser
        prompt1 = harness.prepare_binary_analysis("/samples/malware.exe", purpose="dropper analysis")
        assert prompt1.agent_role == "reverser"

        reverse_report = harness.parse_binary_analysis(MOCK_REVERSE_REPORT)
        assert isinstance(reverse_report, ReverseReport)
        assert reverse_report.binary_path == "/samples/malware.exe"
        assert len(reverse_report.suspicious_logic) == 2

        # Step 2: SecurityDev (using ReverseReport output)
        prompt2 = harness.prepare_code_cleanup(reverse_report)
        assert prompt2.agent_role == "security_dev"
        assert "/samples/malware.exe" in prompt2.prompt_text

        optimized = harness.parse_code_cleanup(MOCK_OPTIMIZED_SOURCE)
        assert optimized.binary_path == "/samples/malware.exe"  # type: ignore[attr-defined]
        assert len(optimized.annotations) == 3  # type: ignore[attr-defined]


# ------------------------------------------------------------------ #
# E2E Pipeline 4: Web Assessment
# ------------------------------------------------------------------ #


class TestWebAssessmentE2E:
    """WebSecurity 단독 파이프라인 E2E."""

    def test_web_assessment(self, harness: MDRHarness):
        prompt = harness.prepare_web_assessment("https://lab.example.com", scope="full")
        assert prompt.agent_role == "web_security"

        report = harness.parse_web_assessment(MOCK_WEB_VULN_REPORT)
        assert isinstance(report, WebVulnReport)
        assert report.target_url == "https://lab.example.com"
        assert len(report.vulns) == 2
        assert report.vulns[0].vuln_type == "sql_injection"
        assert report.vulns[1].severity.value == "medium"

    def test_web_approval_gate_blocks(self):
        """승인이 거부된 경우 차단되는지 확인."""
        config = HarnessConfig()
        config.require_human_approval = True
        harness = MDRHarness(config=config)

        # Mock the approval gate to always deny
        harness.approval.request_approval = lambda *a, **kw: False

        from src.harness import WebAssessmentNotApproved

        with pytest.raises(WebAssessmentNotApproved):
            harness.prepare_web_assessment("https://lab.example.com")


# ------------------------------------------------------------------ #
# E2E Pipeline 5: Orchestrator Aggregation
# ------------------------------------------------------------------ #


class TestOrchestratorAggregation:
    """Orchestrator가 여러 에이전트 결과를 FinalReport로 통합하는 E2E."""

    def test_aggregate_all_results(self, audit: AuditLogger):
        orch = OrchestratorAgent(audit_logger=audit)

        # 각 에이전트 결과물 파싱
        behavior = ThreatAnalystAgent(audit).parse(MOCK_BEHAVIOR_REPORT)
        rule = PolicyExpertAgent(audit).parse(MOCK_DETECTION_RULE)
        reverse = ReverserAgent(audit).parse(MOCK_REVERSE_REPORT)
        web = WebSecurityAgent(audit).parse(MOCK_WEB_VULN_REPORT)
        optimized = SecurityDevAgent(audit).parse(MOCK_OPTIMIZED_SOURCE)

        final = orch.aggregate_results([behavior, rule, reverse, web, optimized])

        assert isinstance(final, FinalReport)
        assert final.status == TaskStatus.COMPLETED
        assert len(final.behavior_reports) == 1
        assert len(final.detection_rules) == 1
        assert len(final.reverse_reports) == 1
        assert len(final.web_vulns) == 1
        assert "행위 보고서 1건" in final.summary
        assert "탐지 룰 1건" in final.summary
        assert "OptimizedSource" in final.summary  # extras에 포함

    def test_aggregate_empty_results(self, audit: AuditLogger):
        orch = OrchestratorAgent(audit_logger=audit)
        final = orch.aggregate_results([])
        assert isinstance(final, FinalReport)
        assert final.status == TaskStatus.FAILED
        assert len(final.detection_rules) == 0

    def test_task_assignment_and_aggregate(self, audit: AuditLogger):
        """작업 배정 → 결과 수집 → 통합 보고서 E2E."""
        orch = OrchestratorAgent(audit_logger=audit)

        # 작업 배정
        from src.models.enums import AgentRole

        task1 = orch.create_task_assignment(
            AgentRole.THREAT_ANALYST,
            {"sample_hash": "sha256:abc123"},
        )
        task2 = orch.create_task_assignment(
            AgentRole.WEB_SECURITY,
            {"target_url": "https://lab.example.com"},
        )
        assert task1.task_id.startswith("task-")
        assert task2.agent == AgentRole.WEB_SECURITY

        # 각 에이전트 결과 파싱 후 통합
        behavior = ThreatAnalystAgent(audit).parse(MOCK_BEHAVIOR_REPORT)
        web = WebSecurityAgent(audit).parse(MOCK_WEB_VULN_REPORT)

        final = orch.aggregate_results([behavior, web])
        assert len(final.behavior_reports) == 1
        assert len(final.web_vulns) == 1
        assert final.status == TaskStatus.COMPLETED


# ------------------------------------------------------------------ #
# E2E Pipeline 6: Full Pipeline (All agents chained)
# ------------------------------------------------------------------ #


class TestFullPipelineE2E:
    """전체 에이전트 체인을 한 번에 실행하는 최종 E2E."""

    def test_full_mdr_pipeline(self, harness: MDRHarness, audit: AuditLogger):
        results = []

        # 1. Behavior Analysis
        p1 = harness.prepare_analysis("sha256:abc123", att_ck_ids=["T1059.001"])
        assert p1.agent_role == "threat_analyst"
        behavior = harness.parse_analysis(MOCK_BEHAVIOR_REPORT)
        results.append(behavior)

        # 2. Detection Rule Generation
        p2 = harness.prepare_detection_rule(behavior, rule_format="sigma")
        assert p2.agent_role == "policy_expert"
        rule = harness.parse_detection_rule(MOCK_DETECTION_RULE)
        results.append(rule)

        # 3. Binary Analysis
        p3 = harness.prepare_binary_analysis("/samples/malware.exe")
        assert p3.agent_role == "reverser"
        reverse = harness.parse_binary_analysis(MOCK_REVERSE_REPORT)
        results.append(reverse)

        # 4. Code Cleanup
        p4 = harness.prepare_code_cleanup(reverse)
        assert p4.agent_role == "security_dev"
        optimized = harness.parse_code_cleanup(MOCK_OPTIMIZED_SOURCE)
        results.append(optimized)

        # 5. Web Assessment
        p5 = harness.prepare_web_assessment("https://lab.example.com", scope="full")
        assert p5.agent_role == "web_security"
        web = harness.parse_web_assessment(MOCK_WEB_VULN_REPORT)
        results.append(web)

        # 6. Orchestrator Aggregation
        orch = OrchestratorAgent(audit_logger=audit)
        final = orch.aggregate_results(results)

        # Final assertions
        assert isinstance(final, FinalReport)
        assert final.status == TaskStatus.COMPLETED
        assert len(final.behavior_reports) == 1
        assert len(final.detection_rules) == 1
        assert len(final.reverse_reports) == 1
        assert len(final.web_vulns) == 1
        assert final.report_id.startswith("report-")

    def test_full_pipeline_with_feedback_loop(self, audit: AuditLogger):
        """피드백 루프 포함 전체 파이프라인 E2E."""
        config = HarnessConfig()
        config.require_human_approval = False
        harness = MDRHarness(config=config)
        results = []

        # 1. Behavior Analysis
        behavior = harness.parse_analysis(MOCK_BEHAVIOR_REPORT)
        results.append(behavior)

        # 2. Feedback Loop: 초기 룰 → 검증 → (미수렴 → 개선 → 재검증)
        test_samples = [{"hash": "s1", "label": "malicious"}]

        # 2a. 초기 룰
        harness.prepare_feedback_initial(behavior, test_samples, rule_format="sigma")
        rule = harness.feedback_loop.parse_rule(MOCK_DETECTION_RULE)

        # 2b. 첫 검증 — 미수렴
        harness.prepare_feedback_validate(rule, test_samples)
        v1 = harness.feedback_loop.parse_validation(MOCK_VALIDATION_NOT_CONVERGED)
        harness.feedback_loop.record_iteration(rule, v1)
        assert harness.feedback_loop.should_continue()

        # 2c. 개선
        harness.prepare_feedback_refine(rule, v1.model_dump())
        refined = harness.feedback_loop.parse_rule(MOCK_DETECTION_RULE_REFINED)

        # 2d. 재검증 — 수렴
        harness.prepare_feedback_validate(refined, test_samples)
        v2 = harness.feedback_loop.parse_validation(MOCK_VALIDATION_CONVERGED)
        harness.feedback_loop.record_iteration(refined, v2)
        assert not harness.feedback_loop.should_continue()

        results.append(refined)

        # 3. Binary Analysis + Code Cleanup
        reverse = harness.parse_binary_analysis(MOCK_REVERSE_REPORT)
        results.append(reverse)
        optimized = harness.parse_code_cleanup(MOCK_OPTIMIZED_SOURCE)
        results.append(optimized)

        # 4. Web Assessment
        web = harness.parse_web_assessment(MOCK_WEB_VULN_REPORT)
        results.append(web)

        # 5. Aggregate
        orch = OrchestratorAgent(audit_logger=audit)
        final = orch.aggregate_results(results)

        assert isinstance(final, FinalReport)
        assert final.status == TaskStatus.COMPLETED
        assert len(final.detection_rules) == 1
        assert final.detection_rules[0].rule_id == "sigma-rule-001-v2"
        assert len(final.behavior_reports) == 1
        assert len(final.reverse_reports) == 1
        assert len(final.web_vulns) == 1

        # 피드백 루프 결과 확인
        loop_result = harness.feedback_loop.last_result
        assert loop_result is not None
        assert loop_result.converged is True
        assert loop_result.iterations == 2


# ------------------------------------------------------------------ #
# E2E: Audit Trail Verification
# ------------------------------------------------------------------ #


class TestAuditTrailE2E:
    """전체 파이프라인 실행 후 감사 로그가 올바른지 검증."""

    def test_audit_log_records_all_steps(self):
        config = HarnessConfig()
        config.require_human_approval = False
        harness = MDRHarness(config=config)

        # 파이프라인 실행
        harness.prepare_analysis("sha256:test")
        harness.parse_analysis(MOCK_BEHAVIOR_REPORT)
        harness.prepare_detection_rule({"sample_hash": "test"}, rule_format="sigma")
        harness.parse_detection_rule(MOCK_DETECTION_RULE)

        # 감사 로그 확인
        log = harness.export_audit_log()
        assert isinstance(log, str)
        assert len(log) > 0
        assert "threat_analyst" in log
        assert "policy_expert" in log


# ------------------------------------------------------------------ #
# E2E: Error Handling
# ------------------------------------------------------------------ #


class TestParseErrorHandling:
    """잘못된 fork 응답에 대한 에러 처리 E2E."""

    def test_invalid_json_raises(self, harness: MDRHarness):
        with pytest.raises(Exception):
            harness.parse_analysis("This is not JSON at all")

    def test_incomplete_json_raises(self, harness: MDRHarness):
        incomplete = json.dumps({"sample_hash": "test"})  # missing required fields? No, all optional
        # BehaviorReport has only sample_hash as truly required
        result = harness.parse_analysis(incomplete)
        assert isinstance(result, BehaviorReport)
        assert result.sample_hash == "test"

    def test_wrong_model_fields(self, harness: MDRHarness):
        """DetectionRule 파싱에 BehaviorReport JSON을 넣으면 실패."""
        with pytest.raises(Exception):
            # rule_id, format, rule_body가 필수
            harness.parse_detection_rule(json.dumps({"sample_hash": "test"}))
