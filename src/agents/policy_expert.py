"""Agent 4: Policy Expert - generates and refines detection rules."""

from __future__ import annotations

import json
import logging
import re
import uuid
from typing import Any

from ..models.contracts import (
    BehaviorReport,
    DetectionRule,
    RuleTestRequest,
    ValidationReport,
)
from ..models.enums import AgentRole, RuleFormat
from .base import BaseAgent

logger = logging.getLogger(__name__)

_ATTACK_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


class PolicyExpertAgent(BaseAgent):
    """Turns behavior reports into Sigma/EQL/YARA detection rules.

    Two entry points via ``process()``:
    - BehaviorReport-shaped input  -> initial DetectionRule
    - ValidationReport-shaped input -> refined DetectionRule
    """

    role = AgentRole.POLICY_EXPERT
    system_prompt = (
        "당신은 탐지 엔지니어링 전문가입니다. 행위 보고서를 기반으로 "
        "Sigma/EQL/YARA 형식의 탐지 룰을 생성합니다. "
        "과탐(FP)과 미탐(FN)을 최소화하는 정밀한 룰을 작성합니다.\n\n"
        "원칙:\n"
        "- 단일 IOC(해시, IP)보다 행위 기반 조건을 우선합니다.\n"
        "- 모든 룰에 MITRE ATT&CK 기법 ID를 매핑합니다.\n"
        "- 정상 관리 도구/업무 프로세스가 걸리지 않도록 필터 조건을 명시합니다.\n"
        "- 응답은 반드시 요청된 JSON 스키마만 출력합니다."
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # rule_id -> latest rule, so refinement can find the rule being validated
        self._rules: dict[str, DetectionRule] = {}

    # ------------------------------------------------------------------ tools

    def get_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "generate_sigma",
                "description": "구조화된 입력으로 Sigma 탐지 룰(YAML) 템플릿을 생성합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "룰 제목"},
                        "logsource_product": {
                            "type": "string",
                            "description": "logsource.product (예: windows)",
                        },
                        "logsource_service": {
                            "type": "string",
                            "description": "logsource.service (예: sysmon)",
                        },
                        "detection_fields": {
                            "type": "object",
                            "description": "detection.selection 필드 매핑. 값은 문자열 또는 문자열 배열.",
                        },
                    },
                    "required": ["title"],
                },
            },
            {
                "name": "generate_eql",
                "description": "이벤트 카테고리와 조건으로 EQL(Elastic Query Language) 탐지 쿼리를 생성합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "event_category": {
                            "type": "string",
                            "description": "이벤트 카테고리 (예: process, file, network, registry)",
                        },
                        "conditions": {
                            "description": "where 조건. 문자열 배열 또는 {필드: 값} 매핑.",
                        },
                    },
                    "required": ["event_category"],
                },
            },
            {
                "name": "generate_yara",
                "description": "식별자/문자열/조건으로 YARA 룰을 생성합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "rule_name": {"type": "string", "description": "YARA rule 식별자"},
                        "strings": {
                            "description": "문자열 정의. 배열 또는 {이름: 값} 매핑.",
                        },
                        "condition": {
                            "type": "string",
                            "description": "condition 섹션 (예: 'any of them')",
                        },
                    },
                    "required": ["rule_name"],
                },
            },
            {
                "name": "validate_syntax",
                "description": "탐지 룰의 문법을 검증합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "rule_body": {"type": "string"},
                        "format": {
                            "type": "string",
                            "enum": [f.value for f in RuleFormat],
                        },
                    },
                    "required": ["rule_body", "format"],
                },
            },
        ]

    # --------------------------------------------------------- tool handlers

    def _register_tool_handlers(self) -> None:
        self.register_handler("generate_sigma", self._handle_generate_sigma)
        self.register_handler("generate_eql", self._handle_generate_eql)
        self.register_handler("generate_yara", self._handle_generate_yara)
        self.register_handler("validate_syntax", self._handle_validate_syntax)

    def _handle_generate_sigma(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Build a Sigma rule (YAML) template from structured fields."""
        title = str(tool_input.get("title") or "Untitled Detection")
        product = str(tool_input.get("logsource_product") or "windows")
        service = str(tool_input.get("logsource_service") or "sysmon")
        fields = tool_input.get("detection_fields") or {}

        selection: list[str] = []
        if isinstance(fields, dict):
            for key, value in fields.items():
                if isinstance(value, (list, tuple)):
                    selection.append(f"    {key}:")
                    selection.extend(f"      - '{item}'" for item in value)
                else:
                    selection.append(f"    {key}: '{value}'")
        if not selection:
            selection = ["    EventID: 1"]

        rule_body = (
            f"title: {title}\n"
            f"id: {uuid.uuid4()}\n"
            "status: experimental\n"
            f"description: Auto-generated Sigma rule for {title}\n"
            "logsource:\n"
            f"  product: {product}\n"
            f"  service: {service}\n"
            "detection:\n"
            "  selection:\n"
            f"{chr(10).join(selection)}\n"
            "  condition: selection\n"
            "falsepositives:\n"
            "  - Legitimate administrative activity\n"
            "level: medium\n"
        )
        syntax = self.validate_syntax(rule_body, RuleFormat.SIGMA)
        return {
            "rule_body": rule_body,
            "format": RuleFormat.SIGMA.value,
            "valid": syntax["valid"],
            "errors": syntax["errors"],
        }

    def _handle_generate_eql(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Build an EQL (Elastic Query Language) query from an event category and conditions."""
        event_category = str(tool_input.get("event_category") or "process")
        conditions = tool_input.get("conditions") or []

        clauses: list[str] = []
        if isinstance(conditions, dict):
            clauses = [f'{key} == "{value}"' for key, value in conditions.items()]
        elif isinstance(conditions, (list, tuple)):
            clauses = [str(c) for c in conditions if str(c).strip()]
        where = " and ".join(clauses) if clauses else "true"

        query = f"{event_category} where {where}"
        syntax = self.validate_syntax(query, RuleFormat.EQL)
        return {
            "query": query,
            "format": RuleFormat.EQL.value,
            "valid": syntax["valid"],
            "errors": syntax["errors"],
        }

    def _handle_generate_yara(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Build a YARA rule from an identifier, strings and a condition."""
        rule_name = str(tool_input.get("rule_name") or "auto_generated_rule")
        strings = tool_input.get("strings") or []
        condition = str(tool_input.get("condition") or "any of them")

        string_lines: list[str] = []
        if isinstance(strings, dict):
            for name, value in strings.items():
                key = name if str(name).startswith("$") else f"${name}"
                string_lines.append(f'        {key} = "{value}"')
        elif isinstance(strings, (list, tuple)):
            for idx, value in enumerate(strings):
                string_lines.append(f'        $s{idx} = "{value}"')
        if not string_lines:
            string_lines = ['        $s0 = "placeholder"']

        rule_body = (
            f"rule {rule_name}\n"
            "{\n"
            "    meta:\n"
            '        description = "Auto-generated YARA rule"\n'
            '        author = "mss-mdr-harness"\n'
            "    strings:\n"
            f"{chr(10).join(string_lines)}\n"
            "    condition:\n"
            f"        {condition}\n"
            "}\n"
        )
        syntax = self.validate_syntax(rule_body, RuleFormat.YARA)
        return {
            "rule_body": rule_body,
            "format": RuleFormat.YARA.value,
            "valid": syntax["valid"],
            "errors": syntax["errors"],
        }

    def _handle_validate_syntax(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Validate a rule body against its declared format."""
        rule_body = str(tool_input.get("rule_body", ""))
        fmt = tool_input.get("format", RuleFormat.SIGMA.value)
        try:
            result = self.validate_syntax(rule_body, fmt)
        except (ValueError, KeyError) as exc:
            return {"valid": False, "errors": [f"unknown format: {exc}"], "warnings": []}
        return {"valid": result["valid"], "errors": result["errors"], "warnings": []}

    # ---------------------------------------------------------------- process

    async def process(self, input_data: dict[str, Any]) -> DetectionRule:
        if "sample_hash" in input_data:
            fmt = RuleFormat(input_data.get("format", RuleFormat.SIGMA))
            report = BehaviorReport.model_validate(
                {k: v for k, v in input_data.items() if k in BehaviorReport.model_fields}
            )
            return self._generate_rule(report, fmt)

        if "rule_id" in input_data and any(
            k in input_data for k in ("fp_count", "fn_count", "tp_count")
        ):
            validation = ValidationReport.model_validate(
                {k: v for k, v in input_data.items() if k in ValidationReport.model_fields}
            )
            current = input_data.get("current_rule")
            if current is not None and not isinstance(current, DetectionRule):
                current = DetectionRule.model_validate(current)
            return self._refine_rule(validation, current)

        raise ValueError(
            "PolicyExpertAgent.process() expects a BehaviorReport (sample_hash) "
            "or a ValidationReport (rule_id + fp_count/fn_count)"
        )

    # ------------------------------------------------------- rule generation

    def generate_sigma(self, report: BehaviorReport) -> DetectionRule:
        return self._generate_rule(report, RuleFormat.SIGMA)

    def generate_eql(self, report: BehaviorReport) -> DetectionRule:
        return self._generate_rule(report, RuleFormat.EQL)

    def generate_yara(self, report: BehaviorReport) -> DetectionRule:
        return self._generate_rule(report, RuleFormat.YARA)

    def _generate_rule(self, report: BehaviorReport, fmt: RuleFormat) -> DetectionRule:
        rule_id = f"{fmt.value}-{uuid.uuid4().hex[:12]}"
        prompt = (
            f"다음 행위 보고서를 기반으로 {fmt.value.upper()} 형식의 탐지 룰을 작성하세요.\n\n"
            f"## 행위 보고서\n```json\n{report.model_dump_json(indent=2)}\n```\n\n"
            f"{self._format_guidance(fmt)}\n\n"
            "## 출력 형식 (JSON만 출력)\n"
            "{\n"
            '  "rule_body": "<완성된 룰 전문>",\n'
            '  "att_ck": ["T1059.001", ...],\n'
            '  "confidence": <0.0~1.0>,\n'
            '  "estimated_fp_rate": <0.0~1.0>,\n'
            '  "rationale": "<탐지 논리와 FP 완화 근거>"\n'
            "}"
        )
        data = self._ask(prompt)

        rule_body = str(data.get("rule_body", "")).strip()
        if not rule_body:
            raise ValueError("LLM returned an empty rule_body")

        syntax = self.validate_syntax(rule_body, fmt)
        if not syntax["valid"]:
            rule_body, syntax = self._repair_syntax(rule_body, fmt, syntax)

        rule = DetectionRule(
            rule_id=rule_id,
            format=fmt,
            att_ck=self._map_attack(data.get("att_ck", []), report.att_ck_ids),
            rule_body=rule_body,
            confidence=self._clamp(data.get("confidence", 0.5)),
            fp_rate=self._clamp(data.get("estimated_fp_rate", 0.0)),
            test_result={
                "stage": "initial",
                "iteration": 0,
                "sample_hash": report.sample_hash,
                "syntax": syntax,
                "rationale": data.get("rationale", ""),
            },
        )
        self._rules[rule.rule_id] = rule
        self._audit.log_message(
            self.role,
            AgentRole.ORCHESTRATOR,
            "DetectionRule",
            f"generated {rule.rule_id} ({fmt.value}) att_ck={rule.att_ck}",
        )
        return rule

    # ------------------------------------------------------- rule refinement

    def _refine_rule(
        self, validation: ValidationReport, current: DetectionRule | None = None
    ) -> DetectionRule:
        current = current or self._rules.get(validation.rule_id)
        if current is None:
            raise ValueError(
                f"Unknown rule_id {validation.rule_id!r}: pass 'current_rule' in input_data"
            )

        metrics = self._metrics(validation)
        prompt = (
            f"다음 {current.format.value.upper()} 탐지 룰을 검증 결과에 맞게 개선하세요.\n\n"
            f"## 현재 룰\n```\n{current.rule_body}\n```\n\n"
            f"## 검증 결과\n```json\n{validation.model_dump_json(indent=2)}\n```\n"
            f"- FP rate: {metrics['fp_rate']:.3f}, FN rate: {metrics['fn_rate']:.3f}\n\n"
            "## 개선 지침\n"
            "- false_triggers 항목은 필터/제외 조건으로 정밀하게 걸러냅니다.\n"
            "- missed_behaviors 항목은 탐지 조건을 추가/완화해 커버합니다.\n"
            "- edge_cases 항목이 올바르게 처리되는지 확인합니다.\n"
            "- 기존 정탐(TP)을 잃지 않도록 변경 범위를 최소화합니다.\n\n"
            f"{self._format_guidance(current.format)}\n\n"
            "## 출력 형식 (JSON만 출력)\n"
            "{\n"
            '  "rule_body": "<개선된 룰 전문>",\n'
            '  "att_ck": ["T1059.001", ...],\n'
            '  "confidence": <0.0~1.0>,\n'
            '  "changes": ["<변경 사항>", ...]\n'
            "}"
        )
        data = self._ask(prompt)

        rule_body = str(data.get("rule_body", "")).strip() or current.rule_body
        syntax = self.validate_syntax(rule_body, current.format)
        if not syntax["valid"]:
            rule_body, syntax = self._repair_syntax(rule_body, current.format, syntax)

        refined = DetectionRule(
            rule_id=current.rule_id,
            format=current.format,
            att_ck=self._map_attack(data.get("att_ck", []), current.att_ck),
            rule_body=rule_body,
            confidence=self._clamp(data.get("confidence", current.confidence)),
            # Measured rate of the rule that was tested; the refined body is unverified
            # until the next validation round.
            fp_rate=metrics["fp_rate"],
            test_result={
                "stage": "refined",
                "iteration": int(current.test_result.get("iteration", 0)) + 1,
                "previous_metrics": metrics,
                "syntax": syntax,
                "changes": data.get("changes", []),
            },
        )
        self._rules[refined.rule_id] = refined
        self._audit.log_message(
            self.role,
            AgentRole.THREAT_ANALYST,
            "DetectionRule",
            f"refined {refined.rule_id} iter={refined.test_result['iteration']} "
            f"prev_fp={metrics['fp_rate']:.3f} prev_fn={metrics['fn_rate']:.3f}",
        )
        return refined

    # ---------------------------------------------------------------- helpers

    def create_test_request(self, rule: DetectionRule, samples: list[str]) -> RuleTestRequest:
        """Build the FP/FN test request sent to the Threat Analyst."""
        request = RuleTestRequest(
            rule_id=rule.rule_id,
            rule_body=rule.rule_body,
            format=rule.format,
            test_samples=list(samples),
        )
        self._rules.setdefault(rule.rule_id, rule)
        self._audit.log_message(
            self.role,
            AgentRole.THREAT_ANALYST,
            "RuleTestRequest",
            f"{rule.rule_id}: {len(samples)} samples",
        )
        return request

    def validate_syntax(self, rule_body: str, fmt: RuleFormat | str) -> dict[str, Any]:
        """Lightweight structural validation. Returns {"valid": bool, "errors": [...]}."""
        fmt = RuleFormat(fmt)
        errors: list[str] = []
        body = rule_body.strip()
        if not body:
            errors.append("rule body is empty")
        elif fmt is RuleFormat.SIGMA:
            errors.extend(self._check_sigma(body))
        elif fmt is RuleFormat.EQL:
            errors.extend(self._check_eql(body))
        elif fmt is RuleFormat.YARA:
            errors.extend(self._check_yara(body))
        return {"valid": not errors, "errors": errors}

    @staticmethod
    def _check_sigma(body: str) -> list[str]:
        try:
            import yaml
        except ImportError:  # fall back to key presence checks
            return [
                f"missing required key: {key}"
                for key in ("title", "logsource", "detection", "condition")
                if not re.search(rf"^\s*{key}\s*:", body, re.MULTILINE)
            ]
        try:
            doc = yaml.safe_load(body)
        except yaml.YAMLError as exc:
            return [f"invalid YAML: {exc}"]
        if not isinstance(doc, dict):
            return ["Sigma rule must be a YAML mapping"]
        errors = [
            f"missing required key: {key}"
            for key in ("title", "logsource", "detection")
            if key not in doc
        ]
        detection = doc.get("detection")
        if isinstance(detection, dict):
            if "condition" not in detection:
                errors.append("detection.condition is missing")
            if len(detection) < 2:
                errors.append("detection has no selection blocks")
        elif "detection" in doc:
            errors.append("detection must be a mapping")
        return errors

    @staticmethod
    def _check_eql(body: str) -> list[str]:
        errors: list[str] = []
        for open_c, close_c in ("()", "[]"):
            if body.count(open_c) != body.count(close_c):
                errors.append(f"unbalanced '{open_c}{close_c}'")
        if body.count('"') % 2:
            errors.append("unbalanced double quotes")
        stripped = body.strip()
        if not stripped:
            errors.append("query is empty")
        elif not re.search(r"\bwhere\b", stripped):
            errors.append("EQL query must contain a 'where' clause")
        valid_categories = {"process", "file", "network", "registry", "dns", "library", "any"}
        first_word = stripped.split()[0].lower() if stripped.split() else ""
        if first_word == "sequence":
            if "[" not in stripped:
                errors.append("sequence query must contain event brackets []")
        elif first_word not in valid_categories:
            errors.append(
                f"EQL query should start with an event category "
                f"({', '.join(sorted(valid_categories))}) or 'sequence'"
            )
        return errors

    @staticmethod
    def _check_yara(body: str) -> list[str]:
        errors: list[str] = []
        if not re.search(r"\brule\s+[A-Za-z_][A-Za-z0-9_]*\s*(:\s*[\w\s]+)?\{", body):
            errors.append("missing 'rule <identifier> {' declaration")
        if not re.search(r"\bcondition\s*:", body):
            errors.append("missing 'condition:' section")
        if body.count("{") != body.count("}"):
            errors.append("unbalanced braces")
        defined = set(re.findall(r"(\$[A-Za-z0-9_]+)\s*=", body))
        cond = body.split("condition", 1)[-1] if "condition" in body else ""
        if defined and not re.search(r"\$|\bthem\b", cond):
            errors.append("strings are defined but never referenced in condition")
        return errors

    def _repair_syntax(
        self, rule_body: str, fmt: RuleFormat, syntax: dict[str, Any]
    ) -> tuple[str, dict[str, Any]]:
        """One LLM round to fix syntax errors; keeps the original if the fix is no better."""
        prompt = (
            f"다음 {fmt.value.upper()} 룰에 문법 오류가 있습니다. 탐지 논리는 유지하고 "
            "문법만 수정하세요.\n\n"
            f"## 룰\n```\n{rule_body}\n```\n\n"
            f"## 오류\n{json.dumps(syntax['errors'], ensure_ascii=False)}\n\n"
            '## 출력 형식 (JSON만 출력)\n{"rule_body": "<수정된 룰 전문>"}'
        )
        try:
            fixed = str(self._ask(prompt).get("rule_body", "")).strip()
        except ValueError as exc:
            logger.warning("syntax repair failed: %s", exc)
            return rule_body, syntax
        if not fixed:
            return rule_body, syntax
        fixed_syntax = self.validate_syntax(fixed, fmt)
        if len(fixed_syntax["errors"]) < len(syntax["errors"]):
            return fixed, fixed_syntax
        return rule_body, syntax

    def _ask(self, prompt: str) -> dict[str, Any]:
        # Run the tool-use loop so the model can draft/validate rules via the
        # registered handlers before returning its final JSON answer.
        text, _ = self._run_agentic_loop([{"role": "user", "content": prompt}])
        data = self._parse_json_response(text)
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object from the LLM")
        return data

    @staticmethod
    def _format_guidance(fmt: RuleFormat) -> str:
        if fmt is RuleFormat.SIGMA:
            return (
                "## 형식 요구사항 (Sigma)\n"
                "- title, id, status, description, logsource, detection(condition 포함), "
                "falsepositives, level, tags(attack.tXXXX) 필드를 포함한 유효한 YAML."
            )
        if fmt is RuleFormat.EQL:
            return (
                "## 형식 요구사항 (EQL)\n"
                "- Elastic EQL 문법: '<event_category> where <condition>' 형식.\n"
                "- 이벤트 카테고리: process, file, network, registry, dns, library.\n"
                "- sequence 쿼리로 다단계 행위 탐지 가능. 필드는 ECS(Elastic Common Schema) 기준."
            )
        return (
            "## 형식 요구사항 (YARA)\n"
            "- meta(description, author, date, att_ck), strings, condition 섹션 포함.\n"
            "- 범용 문자열 단독 매칭을 피하고 여러 지표를 조합한 condition 작성."
        )

    @staticmethod
    def _map_attack(*sources: Any) -> list[str]:
        """Merge and normalise ATT&CK technique IDs, preserving order."""
        seen: dict[str, None] = {}
        for source in sources:
            if isinstance(source, str):
                source = [source]
            for item in source or []:
                tid = str(item).strip().upper()
                if _ATTACK_ID_RE.match(tid):
                    seen.setdefault(tid)
        return list(seen)

    @staticmethod
    def _metrics(validation: ValidationReport) -> dict[str, float]:
        total = validation.total_samples or (
            validation.tp_count + validation.fp_count + validation.fn_count
        )
        positives = validation.tp_count + validation.fn_count
        return {
            "fp_rate": validation.fp_count / total if total else 0.0,
            "fn_rate": validation.fn_count / positives if positives else 0.0,
            "tp_count": validation.tp_count,
            "fp_count": validation.fp_count,
            "fn_count": validation.fn_count,
            "total_samples": total,
        }

    @staticmethod
    def _clamp(value: Any) -> float:
        try:
            return max(0.0, min(1.0, float(value)))
        except (TypeError, ValueError):
            return 0.0
