"""Integration tests with mocked LLM responses."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock, patch

import pytest

from src.agents.threat_analyst import ThreatAnalystAgent
from src.agents.reverser import ReverserAgent
from src.agents.web_security import WebSecurityAgent
from src.agents.policy_expert import PolicyExpertAgent
from src.agents.security_dev import SecurityDevAgent
from src.agents.orchestrator import OrchestratorAgent
from src.config import AgentConfig, FeedbackLoopConfig, HarnessConfig
from src.feedback.loop import FeedbackLoop
from src.governance.audit import AuditLogger
from src.governance.approval import ApprovalGate
from src.harness import MDRHarness
from src.models.enums import AgentRole, RuleFormat


def _make_mock_client(response_text: str):
    """Create a mock Anthropic client that returns the given text."""
    client = MagicMock()
    mock_response = MagicMock()
    mock_block = MagicMock()
    mock_block.type = "text"
    mock_block.text = response_text
    mock_response.content = [mock_block]
    client.messages.create.return_value = mock_response
    return client


# ------------------------------------------------------------------ #
# Agent instantiation tests
# ------------------------------------------------------------------ #

class TestAgentInstantiation:
    def test_all_agents_have_correct_roles(self):
        config = AgentConfig()
        audit = AuditLogger()
        client = MagicMock()

        agents = {
            AgentRole.THREAT_ANALYST: ThreatAnalystAgent(config=config, audit_logger=audit, client=client),
            AgentRole.REVERSER: ReverserAgent(config=config, audit_logger=audit, client=client),
            AgentRole.WEB_SECURITY: WebSecurityAgent(config=config, audit_logger=audit, client=client),
            AgentRole.POLICY_EXPERT: PolicyExpertAgent(config=config, audit_logger=audit, client=client),
            AgentRole.SECURITY_DEV: SecurityDevAgent(config=config, audit_logger=audit, client=client),
            AgentRole.ORCHESTRATOR: OrchestratorAgent(config=config, audit_logger=audit, client=client),
        }

        for expected_role, agent in agents.items():
            assert agent.role == expected_role, f"{agent.__class__.__name__} has wrong role"

    def test_all_agents_have_system_prompts(self):
        config = AgentConfig()
        audit = AuditLogger()
        client = MagicMock()

        for AgentClass in [
            ThreatAnalystAgent, ReverserAgent, WebSecurityAgent,
            PolicyExpertAgent, SecurityDevAgent, OrchestratorAgent,
        ]:
            agent = AgentClass(config=config, audit_logger=audit, client=client)
            assert agent.system_prompt, f"{AgentClass.__name__} has empty system_prompt"
            assert len(agent.system_prompt) > 20

    def test_all_agents_define_tools(self):
        config = AgentConfig()
        audit = AuditLogger()
        client = MagicMock()

        for AgentClass in [
            ThreatAnalystAgent, ReverserAgent, WebSecurityAgent,
            PolicyExpertAgent, SecurityDevAgent,
        ]:
            agent = AgentClass(config=config, audit_logger=audit, client=client)
            tools = agent.get_tools()
            assert isinstance(tools, list)
            assert len(tools) >= 3
            for tool in tools:
                assert "name" in tool or ("type" in tool and "function" in tool)


# ------------------------------------------------------------------ #
# Threat Analyst tests
# ------------------------------------------------------------------ #

class TestThreatAnalyst:
    @pytest.mark.asyncio
    async def test_behavior_analysis(self):
        response = json.dumps({
            "sample_hash": "sha256:test123",
            "att_ck_ids": ["T1059.001"],
            "processes": [{"pid": 100, "name": "cmd.exe", "parent": "explorer.exe", "cmdline": "cmd /c dir"}],
            "registry": [],
            "network": [],
            "files": [],
            "summary": "Test behavior"
        })
        client = _make_mock_client(response)
        agent = ThreatAnalystAgent(config=AgentConfig(), audit_logger=AuditLogger(), client=client)

        result = await agent.process({"sample_hash": "sha256:test123"})
        assert result.sample_hash == "sha256:test123"
        assert "T1059.001" in result.att_ck_ids


# ------------------------------------------------------------------ #
# Policy Expert tests
# ------------------------------------------------------------------ #

class TestPolicyExpert:
    @pytest.mark.asyncio
    async def test_rule_generation(self):
        response = json.dumps({
            "rule_id": "MDR-TEST-001",
            "format": "sigma",
            "att_ck": ["T1059.001"],
            "rule_body": "title: Test Rule\ndetection:\n  selection:\n    EventID: 1\n  condition: selection",
            "confidence": 0.9,
            "fp_rate": 0.01,
            "test_result": {}
        })
        client = _make_mock_client(response)
        agent = PolicyExpertAgent(config=AgentConfig(), audit_logger=AuditLogger(), client=client)

        result = await agent.process({
            "sample_hash": "sha256:test123",
            "att_ck_ids": ["T1059.001"],
            "processes": [{"pid": 1, "name": "cmd.exe", "parent": "explorer.exe", "cmdline": ""}],
            "registry": [], "network": [], "files": [],
            "summary": "Test"
        })
        assert result.rule_id.startswith("sigma-")
        assert result.rule_body


# ------------------------------------------------------------------ #
# Harness wiring tests
# ------------------------------------------------------------------ #

class TestHarnessWiring:
    def test_harness_instantiation(self):
        client = MagicMock()
        config = HarnessConfig()
        config.require_human_approval = False

        harness = MDRHarness(config=config, client=client)
        assert harness.orchestrator._agents is not None
        assert len(harness.orchestrator._agents) == 5

    def test_harness_audit_log_export(self):
        client = MagicMock()
        config = HarnessConfig()
        config.require_human_approval = False

        harness = MDRHarness(config=config, client=client)
        log = harness.export_audit_log()
        assert isinstance(log, str)

    def test_harness_has_feedback_loop(self):
        client = MagicMock()
        config = HarnessConfig()
        config.require_human_approval = False

        harness = MDRHarness(config=config, client=client)
        assert isinstance(harness.feedback_loop, FeedbackLoop)


# ------------------------------------------------------------------ #
# Feedback Loop tests
# ------------------------------------------------------------------ #

class TestFeedbackLoop:
    def _make_agents(self, analyst_responses, policy_responses):
        """Create mock policy and analyst agents with predetermined responses."""
        audit = AuditLogger()
        config = AgentConfig()

        policy = PolicyExpertAgent(config=config, audit_logger=audit, client=MagicMock())
        analyst = ThreatAnalystAgent(config=config, audit_logger=audit, client=MagicMock())

        return policy, analyst, audit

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
        policy = PolicyExpertAgent(config=AgentConfig(), audit_logger=audit, client=MagicMock())
        analyst = ThreatAnalystAgent(config=AgentConfig(), audit_logger=audit, client=MagicMock())

        loop = FeedbackLoop(
            policy_agent=policy,
            analyst_agent=analyst,
            config=config,
            audit=audit,
            approval=approval,
        )
        assert loop.iteration_history == []
