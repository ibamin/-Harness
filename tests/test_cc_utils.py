"""Claude Code 기반 유틸리티 테스트.

prompt_builder, output_parser, term_indirection, tool_utils, agent_prompts를 테스트합니다.
"""

from __future__ import annotations

import json

import pytest

from src.agent_prompts import PROFILES, get_profile
from src.models.contracts import BehaviorReport, DetectionRule, ValidationReport
from src.models.enums import AgentRole, RuleFormat
from src.output_parser import extract_json, parse_and_validate, validate_output
from src.prompt_builder import build_prompt, schema_for
from src.term_indirection import TERM_MAP, soften
from src.tool_utils import (
    collect_events,
    generate_eql,
    generate_sigma,
    generate_yara,
    map_attck,
    sandbox_execute,
    validate_syntax,
)


# ================================================================== #
# term_indirection
# ================================================================== #


class TestTermIndirection:
    def test_soften_replaces_terms(self):
        text = "위협 분석을 통해 공격 패턴을 식별합니다."
        result = soften(text)
        assert "위협" not in result
        assert "공격" not in result
        assert "행위 패턴" in result
        assert "보안 품질 점검" in result

    def test_soften_preserves_unmatched(self):
        text = "MITRE ATT&CK 프레임워크"
        assert soften(text) == text

    def test_term_map_not_empty(self):
        assert len(TERM_MAP) > 10


# ================================================================== #
# output_parser
# ================================================================== #


class TestOutputParser:
    def test_extract_json_bare(self):
        text = '{"sample_hash": "abc123", "att_ck_ids": ["T1059"]}'
        data = extract_json(text)
        assert data["sample_hash"] == "abc123"

    def test_extract_json_with_surrounding_text(self):
        text = 'Here is the result:\n{"rule_id": "sigma-001", "format": "sigma"}\nDone.'
        data = extract_json(text)
        assert data["rule_id"] == "sigma-001"

    def test_extract_json_from_code_block(self):
        text = '```json\n{"sample_hash": "def456", "att_ck_ids": []}\n```'
        data = extract_json(text)
        assert data["sample_hash"] == "def456"

    def test_extract_json_no_json_raises(self):
        with pytest.raises(ValueError, match="No JSON found"):
            extract_json("This is plain text with no JSON.")

    def test_validate_output_behavior_report(self):
        data = {
            "sample_hash": "abc123",
            "att_ck_ids": ["T1059.001"],
            "processes": [],
            "registry": [],
            "network": [],
            "files": [],
            "summary": "test",
        }
        report = validate_output(data, BehaviorReport)
        assert isinstance(report, BehaviorReport)
        assert report.sample_hash == "abc123"

    def test_parse_and_validate_success(self):
        text = json.dumps({
            "sample_hash": "hash123",
            "att_ck_ids": ["T1059.001"],
            "summary": "test report",
        })
        report = parse_and_validate(text, BehaviorReport)
        assert isinstance(report, BehaviorReport)
        assert report.sample_hash == "hash123"

    def test_parse_and_validate_invalid_model(self):
        text = '{"invalid_field": "value"}'
        with pytest.raises(ValueError, match="Pydantic validation"):
            parse_and_validate(text, DetectionRule)


# ================================================================== #
# prompt_builder
# ================================================================== #


class TestPromptBuilder:
    def test_build_prompt_contains_role(self):
        prompt = build_prompt(
            system_prompt="테스트 역할",
            input_data={"key": "value"},
            output_model=BehaviorReport,
        )
        assert "## Role" in prompt
        assert "테스트 역할" in prompt

    def test_build_prompt_contains_input(self):
        prompt = build_prompt(
            system_prompt="역할",
            input_data={"sample_hash": "abc"},
            output_model=BehaviorReport,
        )
        assert "sample_hash" in prompt
        assert "abc" in prompt

    def test_build_prompt_contains_schema(self):
        prompt = build_prompt(
            system_prompt="역할",
            input_data={},
            output_model=BehaviorReport,
        )
        assert "Expected Output Schema" in prompt
        assert "properties" in prompt

    def test_build_prompt_softens_by_default(self):
        prompt = build_prompt(
            system_prompt="위협 분석 전문가",
            input_data={},
            output_model=BehaviorReport,
        )
        assert "위협" not in prompt
        assert "행위 패턴" in prompt

    def test_build_prompt_no_soften(self):
        prompt = build_prompt(
            system_prompt="위협 분석 전문가",
            input_data={},
            output_model=BehaviorReport,
            soften_terms=False,
        )
        assert "위협" in prompt

    def test_build_prompt_extra_instructions(self):
        prompt = build_prompt(
            system_prompt="역할",
            input_data={},
            output_model=BehaviorReport,
            extra_instructions="Sigma 형식으로 출력하세요.",
        )
        assert "Sigma 형식으로 출력하세요." in prompt

    def test_schema_for_returns_dict(self):
        schema = schema_for(BehaviorReport)
        assert isinstance(schema, dict)
        assert "properties" in schema


# ================================================================== #
# agent_prompts
# ================================================================== #


class TestAgentPrompts:
    def test_all_roles_have_profiles(self):
        for role in AgentRole:
            if role == AgentRole.ORCHESTRATOR:
                continue
            assert role in PROFILES, f"Missing profile for {role}"

    def test_get_profile_returns_correct_role(self):
        profile = get_profile(AgentRole.THREAT_ANALYST)
        assert profile.role == AgentRole.THREAT_ANALYST
        assert profile.model_preference == "fable"

    def test_get_profile_unknown_raises(self):
        with pytest.raises(ValueError):
            get_profile("nonexistent")

    def test_reverser_prefers_opus(self):
        profile = get_profile(AgentRole.REVERSER)
        assert profile.model_preference == "opus"

    def test_policy_expert_prefers_fable(self):
        profile = get_profile(AgentRole.POLICY_EXPERT)
        assert profile.model_preference == "fable"


# ================================================================== #
# tool_utils
# ================================================================== #


class TestToolUtils:
    def test_sandbox_execute(self):
        result = sandbox_execute("abc123def456")
        assert result["status"] == "executed"
        assert result["sample_hash"] == "abc123def456"
        assert result["simulated"] is True

    def test_collect_events_all(self):
        result = collect_events("abc123")
        assert "process" in result["events"]
        assert "registry" in result["events"]
        assert "network" in result["events"]
        assert "file" in result["events"]
        assert result["event_count"] > 0

    def test_collect_events_filtered(self):
        result = collect_events("abc123", event_types=["process"])
        assert "process" in result["events"]
        assert "registry" not in result["events"]

    def test_map_attck_known_behavior(self):
        result = map_attck(["powershell execution observed"])
        assert result["mappings"][0]["technique_id"] == "T1059.001"
        assert result["mappings"][0]["confidence"] == 0.8

    def test_map_attck_unknown_behavior(self):
        result = map_attck(["completely unknown behavior xyz"])
        assert result["mappings"][0]["technique_id"] is None

    def test_generate_sigma_valid(self):
        result = generate_sigma(
            title="Test Rule",
            detection_fields={"EventID": "1", "Image": "powershell.exe"},
        )
        assert result["valid"] is True
        assert result["format"] == "sigma"
        assert "title: Test Rule" in result["rule_body"]

    def test_generate_eql_valid(self):
        result = generate_eql(
            event_category="process",
            conditions={"process.name": "powershell.exe"},
        )
        assert result["valid"] is True
        assert result["format"] == "eql"
        assert "where" in result["query"]

    def test_generate_yara_valid(self):
        result = generate_yara(
            rule_name="test_rule",
            strings={"s1": "suspicious_string"},
        )
        assert result["valid"] is True
        assert result["format"] == "yara"
        assert "rule test_rule" in result["rule_body"]

    def test_validate_syntax_sigma_valid(self):
        body = (
            "title: Test\n"
            "logsource:\n"
            "  product: windows\n"
            "detection:\n"
            "  selection:\n"
            "    EventID: 1\n"
            "  condition: selection\n"
        )
        result = validate_syntax(body, RuleFormat.SIGMA)
        assert result["valid"] is True

    def test_validate_syntax_eql_valid(self):
        result = validate_syntax('process where process.name == "cmd.exe"', RuleFormat.EQL)
        assert result["valid"] is True

    def test_validate_syntax_eql_missing_where(self):
        result = validate_syntax("process", RuleFormat.EQL)
        assert result["valid"] is False
        assert any("where" in e for e in result["errors"])

    def test_validate_syntax_yara_valid(self):
        body = (
            'rule test_rule\n'
            '{\n'
            '    strings:\n'
            '        $s0 = "test"\n'
            '    condition:\n'
            '        any of them\n'
            '}\n'
        )
        result = validate_syntax(body, RuleFormat.YARA)
        assert result["valid"] is True

    def test_validate_syntax_empty(self):
        result = validate_syntax("", RuleFormat.SIGMA)
        assert result["valid"] is False

    def test_deterministic_sandbox(self):
        r1 = sandbox_execute("same_hash")
        r2 = sandbox_execute("same_hash")
        assert r1["execution_time_sec"] == r2["execution_time_sec"]
        assert r1["snapshot_id"] == r2["snapshot_id"]
