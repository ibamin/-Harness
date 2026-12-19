"""Integration tests — Prompt-as-Code pattern (no API calls)."""

from __future__ import annotations

import json

import pytest

from src.agents.threat_analyst import ThreatAnalystAgent
from src.agents.reverser import ReverserAgent
from src.agents.web_security import WebSecurityAgent
from src.agents.policy_expert import PolicyExpertAgent
from src.agents.security_dev import SecurityDevAgent
from src.agents.orchestrator import OrchestratorAgent
from src.config import FeedbackLoopConfig, HarnessConfig
from src.feedback.loop import FeedbackLoop
from src.governance.audit import AuditLogger
from src.governance.approval import ApprovalGate
from src.harness import MDRHarness
from src.models.enums import AgentRole, RuleFormat


# ------------------------------------------------------------------ #
# Agent instantiation tests
# ------------------------------------------------------------------ #

class TestAgentInstantiation:
    def test_all_agents_have_correct_roles(self):
        audit = AuditLogger()

        agents = {
            AgentRole.THREAT_ANALYST: ThreatAnalystAgent(audit_logger=audit),
            AgentRole.REVERSER: ReverserAgent(audit_logger=audit),
            AgentRole.WEB_SECURITY: WebSecurityAgent(audit_logger=audit),
            AgentRole.POLICY_EXPERT: PolicyExpertAgent(audit_logger=audit),
            AgentRole.SECURITY_DEV: SecurityDevAgent(audit_logger=audit),
            AgentRole.ORCHESTRATOR: OrchestratorAgent(audit_logger=audit),
        }

        for expected_role, agent in agents.items():
            assert agent.role == expected_role, f"{agent.__class__.__name__} has wrong role"

    def test_all_agents_have_system_prompts(self):
        audit = AuditLogger()

        for AgentClass in [
            ThreatAnalystAgent, ReverserAgent, WebSecurityAgent,
            PolicyExpertAgent, SecurityDevAgent, OrchestratorAgent,
        ]:
            agent = AgentClass(audit_logger=audit)
            assert agent.system_prompt, f"{AgentClass.__name__} has empty system_prompt"
            assert len(agent.system_prompt) > 20

    def test_all_agents_define_tools(self):
        audit = AuditLogger()

        for AgentClass in [
            ThreatAnalystAgent, ReverserAgent, WebSecurityAgent,
            PolicyExpertAgent, SecurityDevAgent,
        ]:
            agent = AgentClass(audit_logger=audit)
            tools = agent.get_tools()
            assert isinstance(tools, list)
            assert len(tools) >= 3
            for tool in tools:
                assert "name" in tool or ("type" in tool and "function" in tool)

    def test_all_agents_have_output_model(self):
        from src.models.contracts import (
            BehaviorReport, ReverseReport, WebVulnReport,
            DetectionRule, FinalReport,
        )
        from src.agents.security_dev import OptimizedSource

        expected = {
            ThreatAnalystAgent: BehaviorReport,
            ReverserAgent: ReverseReport,
            WebSecurityAgent: WebVulnReport,
            PolicyExpertAgent: DetectionRule,
            SecurityDevAgent: OptimizedSource,
            OrchestratorAgent: FinalReport,
        }

        for AgentClass, model_cls in expected.items():
            agent = AgentClass(audit_logger=AuditLogger())
            assert agent._output_model() is model_cls, (
                f"{AgentClass.__name__}._output_model() should return {model_cls.__name__}"
            )


# ------------------------------------------------------------------ #
# Prepare / Parse tests (Prompt-as-Code pattern)
# ------------------------------------------------------------------ #

class TestPrepareAndParse:
    def test_threat_analyst_prepare(self):
        agent = ThreatAnalystAgent()
        prompt = agent.prepare({"sample_hash": "sha256:abc123", "att_ck_ids": ["T1059.001"]})
        assert prompt.agent_role == "threat_analyst"
        assert "sha256:abc123" in prompt.prompt_text
        assert prompt.output_model_name == "BehaviorReport"

    def test_threat_analyst_parse(self):
        agent = ThreatAnalystAgent()
        response = json.dumps({
            "sample_hash": "sha256:abc123",
            "att_ck_ids": ["T1059.001"],
            "processes": [],
            "registry": [],
            "network": [],
            "files": [],
            "summary": "Test analysis",
        })
        result = agent.parse(response)
        assert result.sample_hash == "sha256:abc123"

    def test_policy_expert_prepare(self):
        agent = PolicyExpertAgent()
        prompt = agent.prepare({
            "sample_hash": "sha256:test",
            "att_ck_ids": ["T1059.001"],
            "processes": [],
            "registry": [],
            "network": [],
            "files": [],
            "summary": "test",
        })
        assert prompt.agent_role == "policy_expert"
        assert prompt.output_model_name == "DetectionRule"

    def test_reverser_prepare(self):
        agent = ReverserAgent()
        prompt = agent.prepare({"binary_path": "/tmp/sample.exe"})
        assert prompt.agent_role == "reverser"
        assert "/tmp/sample.exe" in prompt.prompt_text

    def test_web_security_prepare(self):
        agent = WebSecurityAgent()
        prompt = agent.prepare({"target_url": "https://example.com"})
        assert prompt.agent_role == "web_security"
        assert "example.com" in prompt.prompt_text

    def test_security_dev_prepare(self):
        agent = SecurityDevAgent()
        prompt = agent.prepare({"binary_path": "/tmp/x.exe", "decompiled_code": "int main(){}"})
        assert prompt.agent_role == "security_dev"
        assert prompt.output_model_name == "OptimizedSource"


# ------------------------------------------------------------------ #
# Harness wiring tests
# ------------------------------------------------------------------ #

class TestHarnessWiring:
    def test_harness_instantiation(self):
        config = HarnessConfig()
        config.require_human_approval = False

        harness = MDRHarness(config=config)
        assert harness.threat_analyst is not None
        assert harness.policy_expert is not None
        assert harness.reverser is not None
        assert harness.web_security is not None
        assert harness.security_dev is not None

    def test_harness_audit_log_export(self):
        config = HarnessConfig()
        config.require_human_approval = False

        harness = MDRHarness(config=config)
        log = harness.export_audit_log()
        assert isinstance(log, str)

    def test_harness_has_feedback_loop(self):
        config = HarnessConfig()
        config.require_human_approval = False

        harness = MDRHarness(config=config)
        assert isinstance(harness.feedback_loop, FeedbackLoop)

    def test_harness_prepare_analysis(self):
        harness = MDRHarness()
        prompt = harness.prepare_analysis("sha256:abc123", att_ck_ids=["T1059.001"])
        assert "sha256:abc123" in prompt.prompt_text
        assert prompt.agent_role == "threat_analyst"

    def test_harness_prepare_and_parse_round_trip(self):
        harness = MDRHarness()
        prompt = harness.prepare_analysis("sha256:test")
        assert prompt.output_model_name == "BehaviorReport"
        response = json.dumps({
            "sample_hash": "sha256:test",
            "att_ck_ids": [],
            "processes": [],
            "registry": [],
            "network": [],
            "files": [],
            "summary": "round trip test",
        })
        result = harness.parse_analysis(response)
        assert result.sample_hash == "sha256:test"


# ------------------------------------------------------------------ #
# Feedback Loop tests
# ------------------------------------------------------------------ #

class TestFeedbackLoop:
    def test_feedback_loop_config(self):
        config = FeedbackLoopConfig(
            max_fp_rate=0.05,
            max_fn_rate=0.03,
            max_iterations=5,
            min_test_samples=30,
        )
        assert config.max_fp_rate == 0.05
        assert config.max_iterations == 5

    def test_feedback_loop_instantiation(self):
        audit = AuditLogger()
        config = FeedbackLoopConfig()
        approval = ApprovalGate(require_approval=False)
        policy = PolicyExpertAgent(audit_logger=audit)
        analyst = ThreatAnalystAgent(audit_logger=audit)

        loop = FeedbackLoop(
            policy_agent=policy,
            analyst_agent=analyst,
            config=config,
            audit=audit,
            approval=approval,
        )
        assert loop.iteration_history == []
