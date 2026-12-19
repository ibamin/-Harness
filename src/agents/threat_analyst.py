"""Threat Analyst agent (Agent 1).

Observes a sample's behavior inside an isolated environment, collects OS
events (process / registry / network / file), and maps the observed
activity to the MITRE ATT&CK framework. Also runs in a rule-validation
mode, replaying samples against a candidate detection rule to measure how
well it fires.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from pydantic import BaseModel, ValidationError

from ..config import AgentConfig
from ..governance.audit import AuditLogger
from ..governance.sandbox import SandboxConfig
from ..models.contracts import (
    BehaviorReport,
    FileAction,
    NetworkActivity,
    ProcessInfo,
    RegistryAction,
    RuleTestRequest,
    ValidationReport,
)
from ..models.enums import AgentRole
from .base import BaseAgent, ToolResult

logger = logging.getLogger(__name__)


EVENT_TYPES = ("process", "registry", "network", "file")

# Keyword -> (technique_id, technique_name) table used by the simulated
# map_attck backend. First matching keyword wins.
_ATTCK_KEYWORDS: list[tuple[tuple[str, ...], str, str]] = [
    (("powershell",), "T1059.001", "Command and Scripting Interpreter: PowerShell"),
    (("cmd.exe", "command shell", "명령 프롬프트"), "T1059.003",
     "Command and Scripting Interpreter: Windows Command Shell"),
    (("run key", "currentversion\\run", "레지스트리 지속", "자동 실행", "autorun"),
     "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"),
    (("scheduled task", "schtasks", "예약 작업"), "T1053.005",
     "Scheduled Task/Job: Scheduled Task"),
    (("inject", "주입", "hollow"), "T1055", "Process Injection"),
    (("beacon", "비콘", "c2", "https", "http"), "T1071.001",
     "Application Layer Protocol: Web Protocols"),
    (("dns",), "T1071.004", "Application Layer Protocol: DNS"),
    (("encrypt", "암호화"), "T1486", "Data Encrypted for Impact"),
    (("obfuscat", "난독", "encoded", "base64", "인코딩"), "T1027",
     "Obfuscated Files or Information"),
    (("registry", "레지스트리"), "T1112", "Modify Registry"),
    (("drop", "드롭", "temp", "파일 생성", "download", "다운로드"), "T1105",
     "Ingress Tool Transfer"),
    (("discover", "탐색", "systeminfo", "whoami"), "T1082", "System Information Discovery"),
]


SYSTEM_PROMPT = """당신은 보안 분석 전문가입니다. 격리된 환경에서 분석 대상 샘플의 \
행위를 관찰하고 프로세스/레지스트리/네트워크/파일 이벤트를 정리합니다. \
관찰된 행위를 MITRE ATT&CK 프레임워크에 매핑합니다.

원칙:
- 모든 관찰은 격리된(네트워크 차단) 분석 환경에서만 수행합니다.
- 추측보다 관찰된 이벤트를 근거로 보고합니다.
- 프로세스 생성/주입, 레지스트리 지속성, 네트워크 비콘, 파일 생성/암호화 등 \
방어 탐지에 유용한 행위를 구조화하여 기록합니다.
- 각 행위에는 가능한 경우 ATT&CK Technique ID(예: T1059, T1547)를 붙입니다.
- 룰 검증 모드에서는 샘플 집합에 대해 후보 탐지 룰이 얼마나 정확히 동작하는지 \
(정탐/오탐/미탐) 계량적으로 평가합니다.

출력은 항상 요청된 스키마에 맞는 단일 JSON 객체로만 응답합니다."""


class ThreatAnalystAgent(BaseAgent):
    """Agent 1: behavioral analysis + detection-rule validation."""

    role = AgentRole.THREAT_ANALYST
    system_prompt = SYSTEM_PROMPT

    def __init__(
        self,
        config: AgentConfig | None = None,
        audit_logger: AuditLogger | None = None,
        client: Any | None = None,
        sandbox: SandboxConfig | None = None,
    ):
        super().__init__(config=config, audit_logger=audit_logger, client=client)
        self._sandbox = sandbox or SandboxConfig.for_threat_analyst()

    # ------------------------------------------------------------------ tools
    def get_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "sandbox_execute",
                "description": (
                    "격리된 분석 환경(VM, 네트워크 차단)에서 샘플을 실행하여 "
                    "동적 행위를 재현한다. 스냅샷 기반으로 실행 후 환경을 되돌린다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "sample_hash": {
                            "type": "string",
                            "description": "분석 대상 샘플의 해시(sha256).",
                        },
                        "timeout_sec": {
                            "type": "integer",
                            "description": "최대 실행(관찰) 시간(초).",
                            "default": 300,
                        },
                    },
                    "required": ["sample_hash"],
                },
            },
            {
                "name": "collect_events",
                "description": (
                    "실행 중 발생한 OS 이벤트(프로세스, 레지스트리, 네트워크, 파일)를 "
                    "수집하여 구조화한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "sample_hash": {"type": "string"},
                        "event_types": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": ["process", "registry", "network", "file"],
                            },
                            "description": "수집할 이벤트 범주. 비우면 전체.",
                        },
                    },
                    "required": ["sample_hash"],
                },
            },
            {
                "name": "map_attck",
                "description": (
                    "수집된 행위를 MITRE ATT&CK Technique ID로 매핑한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "behaviors": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "관찰된 행위 설명 목록.",
                        }
                    },
                    "required": ["behaviors"],
                },
            },
        ]

    # --------------------------------------------------------- tool handlers
    def _register_tool_handlers(self) -> None:
        self.register_handler("sandbox_execute", self._handle_sandbox_execute)
        self.register_handler("collect_events", self._handle_collect_events)
        self.register_handler("map_attck", self._handle_map_attck)

    @staticmethod
    def _seed(value: str) -> int:
        """Stable per-input seed so simulated results are reproducible."""
        return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:8], 16)

    def _handle_sandbox_execute(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated isolated-environment run (no real backend attached)."""
        sample_hash = str(input.get("sample_hash", ""))
        if not sample_hash:
            return {"status": "error", "error": "sample_hash is required"}
        timeout_sec = int(input.get("timeout_sec") or 300)
        seed = self._seed(sample_hash)
        execution_time = min(timeout_sec, 45 + seed % 120)
        return {
            "status": "executed",
            "sample_hash": sample_hash,
            "execution_time_sec": execution_time,
            "timeout_sec": timeout_sec,
            "snapshot_id": f"snap-{seed:08x}",
            "snapshot_reverted": True,
            "events_collected": True,
            "simulated": True,
        }

    def _handle_collect_events(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated OS event collection, filtered by requested categories."""
        sample_hash = str(input.get("sample_hash", ""))
        if not sample_hash:
            return {"error": "sample_hash is required"}
        requested = [
            t for t in (input.get("event_types") or EVENT_TYPES) if t in EVENT_TYPES
        ] or list(EVENT_TYPES)

        seed = self._seed(sample_hash)
        short = sample_hash[:8] or "sample"
        pid = 2000 + seed % 6000
        host = f"203.0.113.{1 + seed % 254}"  # TEST-NET-3 (documentation range)

        catalog: dict[str, list[dict[str, Any]]] = {
            "process": [
                {
                    "pid": pid,
                    "name": f"{short}.exe",
                    "parent": "explorer.exe",
                    "cmdline": f"C:\\Users\\analyst\\Desktop\\{short}.exe",
                },
                {
                    "pid": pid + 4,
                    "name": "powershell.exe",
                    "parent": f"{short}.exe",
                    "cmdline": "powershell.exe -NoProfile -WindowStyle Hidden "
                               "-EncodedCommand <redacted>",
                },
            ],
            "registry": [
                {
                    "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                    "action": "set_value",
                    "value": f"C:\\Users\\analyst\\AppData\\Roaming\\{short}.exe",
                },
            ],
            "network": [
                {
                    "dst": f"{host}:443",
                    "protocol": "HTTPS",
                    "bytes_sent": 512 + seed % 1024,
                    "bytes_recv": 2048 + seed % 4096,
                },
            ],
            "file": [
                {
                    "path": f"C:\\Users\\analyst\\AppData\\Roaming\\{short}.exe",
                    "action": "create",
                },
                {
                    "path": f"C:\\Users\\analyst\\AppData\\Local\\Temp\\{short}.tmp",
                    "action": "write",
                },
            ],
        }

        events = {etype: catalog[etype] for etype in requested}
        return {
            "sample_hash": sample_hash,
            "event_types": requested,
            "events": events,
            "event_count": sum(len(v) for v in events.values()),
            "simulated": True,
        }

    def _handle_map_attck(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated keyword-based ATT&CK technique mapping."""
        behaviors = input.get("behaviors") or []
        if isinstance(behaviors, str):
            behaviors = [behaviors]

        mappings: list[dict[str, Any]] = []
        for behavior in behaviors:
            text = str(behavior)
            lowered = text.lower()
            technique_id, technique_name, confidence = "", "", 0.0
            for keywords, tid, tname in _ATTCK_KEYWORDS:
                if any(k in lowered for k in keywords):
                    technique_id, technique_name, confidence = tid, tname, 0.8
                    break
            mappings.append(
                {
                    "behavior": text,
                    "technique_id": technique_id or None,
                    "technique_name": technique_name or "unmapped",
                    "confidence": confidence,
                }
            )
        return {"mappings": mappings, "simulated": True}

    # ------------------------------------------------------ tool-history fallback
    @staticmethod
    def _last_tool_result(
        tool_history: list[ToolResult], tool_name: str
    ) -> dict[str, Any]:
        """Return the most recent parsed result for ``tool_name`` (or {})."""
        for entry in reversed(tool_history):
            if entry.tool_name != tool_name:
                continue
            result = entry.result
            if isinstance(result, str):
                try:
                    result = json.loads(result)
                except json.JSONDecodeError:
                    continue
            if isinstance(result, dict) and "error" not in result:
                return result
        return {}

    def _behavior_data_from_tools(
        self, sample_hash: str, tool_history: list[ToolResult]
    ) -> dict[str, Any]:
        """Build BehaviorReport-shaped data from tool results when the LLM
        produced no usable final text."""
        if not tool_history:
            return {}
        events = self._last_tool_result(tool_history, "collect_events").get("events", {})
        mappings = self._last_tool_result(tool_history, "map_attck").get("mappings", [])
        att_ck_ids = [
            m["technique_id"] for m in mappings
            if isinstance(m, dict) and m.get("technique_id")
        ]
        return {
            "sample_hash": sample_hash,
            "att_ck_ids": list(dict.fromkeys(att_ck_ids)),
            "processes": events.get("process", []),
            "registry": events.get("registry", []),
            "network": events.get("network", []),
            "files": events.get("file", []),
            "summary": (
                "LLM 최종 응답이 없어 도구 실행 결과"
                f"({len(tool_history)}건)를 기반으로 구성한 보고서입니다."
            ),
        }

    # ---------------------------------------------------------------- process
    async def process(self, input_data: dict[str, Any]) -> BaseModel:
        """Dispatch to behavior-analysis or rule-validation mode.

        - ``sample_hash`` present  -> BehaviorReport (analysis mode)
        - ``rule_id`` present      -> ValidationReport (rule-test mode)
        """
        if isinstance(input_data, BaseModel):
            input_data = input_data.model_dump()

        if "rule_id" in input_data:
            return await self._validate_rule(input_data)
        if "sample_hash" in input_data:
            return await self._analyze_sample(input_data)

        raise ValueError(
            "ThreatAnalystAgent.process requires either 'sample_hash' "
            "(analysis) or 'rule_id' (validation) in input_data."
        )

    # --------------------------------------------------------- analysis mode
    async def _analyze_sample(self, input_data: dict[str, Any]) -> BehaviorReport:
        sample_hash = input_data["sample_hash"]
        requested_ids = input_data.get("att_ck_ids", [])

        self._audit.log_agent_call(
            self.role, f"analyze sample={sample_hash} sandbox={self._sandbox.isolation}"
        )

        prompt = (
            "격리된 분석 환경에서 아래 샘플의 동적 행위를 관찰한 결과를 보고하세요.\n\n"
            f"- sample_hash: {sample_hash}\n"
            f"- 사전 식별된 ATT&CK 후보: {requested_ids or '없음'}\n"
            f"- 샌드박스: isolation={self._sandbox.isolation}, "
            f"network={self._sandbox.network}\n\n"
            "다음 JSON 스키마에 정확히 맞춰 단일 JSON 객체로만 응답하세요:\n"
            "{\n"
            '  "sample_hash": str,\n'
            '  "att_ck_ids": [str],              // 예: ["T1059.001", "T1547.001"]\n'
            '  "processes": [{"pid": int, "name": str, "parent": str, "cmdline": str}],\n'
            '  "registry": [{"key": str, "action": str, "value": str}],\n'
            '  "network": [{"dst": str, "protocol": str, "bytes_sent": int, "bytes_recv": int}],\n'
            '  "files": [{"path": str, "action": str}],\n'
            '  "summary": str                    // 한국어 요약\n'
            "}\n"
        )

        messages = [{"role": "user", "content": prompt}]
        raw, tool_history = self._run_agentic_loop(messages)

        if not raw.strip():
            logger.warning(
                "Empty final text for sample=%s; falling back to %d tool result(s).",
                sample_hash, len(tool_history),
            )
            data = self._behavior_data_from_tools(sample_hash, tool_history)
        else:
            try:
                data = self._parse_json_response(raw)
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Failed to parse behavior JSON (%s); using tool-history fallback.",
                    exc,
                )
                data = self._behavior_data_from_tools(sample_hash, tool_history)
        if not isinstance(data, dict):
            data = {}

        report = self._build_behavior_report(sample_hash, requested_ids, data)

        self._audit.log_message(
            source=self.role,
            target=AgentRole.POLICY_EXPERT,
            data_contract="BehaviorReport",
            detail=f"sample={sample_hash} attck={report.att_ck_ids}",
        )
        return report

    def _build_behavior_report(
        self,
        sample_hash: str,
        requested_ids: list[str],
        data: dict[str, Any],
    ) -> BehaviorReport:
        def _coerce(model: type[BaseModel], items: Any) -> list[Any]:
            out: list[Any] = []
            for item in items or []:
                if isinstance(item, dict):
                    try:
                        out.append(model(**item))
                    except ValidationError as exc:
                        logger.debug("skip malformed %s: %s", model.__name__, exc)
            return out

        att_ck = data.get("att_ck_ids") or requested_ids or []
        # Preserve any caller-provided IDs even if the model omitted them.
        merged = list(dict.fromkeys([*requested_ids, *att_ck]))

        return BehaviorReport(
            sample_hash=data.get("sample_hash") or sample_hash,
            att_ck_ids=merged,
            processes=_coerce(ProcessInfo, data.get("processes")),
            registry=_coerce(RegistryAction, data.get("registry")),
            network=_coerce(NetworkActivity, data.get("network")),
            files=_coerce(FileAction, data.get("files")),
            summary=data.get("summary", ""),
        )

    # ------------------------------------------------------- validation mode
    async def _validate_rule(self, input_data: dict[str, Any]) -> ValidationReport:
        request = (
            input_data
            if isinstance(input_data, RuleTestRequest)
            else RuleTestRequest(**input_data)
        )

        self._audit.log_agent_call(
            self.role,
            f"validate rule={request.rule_id} format={request.format} "
            f"samples={len(request.test_samples)}",
        )

        prompt = (
            "후보 탐지 룰을 샘플 집합에 대해 재생(replay)하여 탐지 정확도를 평가하세요.\n\n"
            f"- rule_id: {request.rule_id}\n"
            f"- format: {request.format}\n"
            f"- test_samples ({len(request.test_samples)}개): "
            f"{request.test_samples}\n\n"
            "룰 본문:\n"
            f"```\n{request.rule_body}\n```\n\n"
            "각 샘플의 행위를 재현한 뒤, 룰이 올바르게 동작했는지 집계하세요. "
            "정탐(TP), 오탐(FP), 미탐(FN)을 세고, 경계 사례와 놓친 행위, "
            "잘못 발동한 상황을 정리하세요.\n\n"
            "다음 JSON 스키마에 정확히 맞춰 단일 JSON 객체로만 응답하세요:\n"
            "{\n"
            '  "rule_id": str,\n'
            '  "tp_count": int,\n'
            '  "fp_count": int,\n'
            '  "fn_count": int,\n'
            '  "total_samples": int,\n'
            '  "edge_cases": [str],\n'
            '  "missed_behaviors": [str],\n'
            '  "false_triggers": [str]\n'
            "}\n"
        )

        messages = [{"role": "user", "content": prompt}]
        raw, tool_history = self._run_agentic_loop(messages)

        if not raw.strip():
            # Tool results alone cannot establish TP/FP/FN counts, so the
            # fallback is an all-zero report over the requested sample set.
            logger.warning(
                "Empty final text for rule=%s after %d tool call(s); "
                "returning zero-count fallback.",
                request.rule_id, len(tool_history),
            )
            data = {}
        else:
            try:
                data = self._parse_json_response(raw)
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Failed to parse validation JSON (%s); using fallback.", exc
                )
                data = {}
        if not isinstance(data, dict):
            data = {}

        report = ValidationReport(
            rule_id=data.get("rule_id") or request.rule_id,
            tp_count=int(data.get("tp_count", 0)),
            fp_count=int(data.get("fp_count", 0)),
            fn_count=int(data.get("fn_count", 0)),
            total_samples=int(
                data.get("total_samples", len(request.test_samples))
            ),
            edge_cases=list(data.get("edge_cases", [])),
            missed_behaviors=list(data.get("missed_behaviors", [])),
            false_triggers=list(data.get("false_triggers", [])),
        )

        self._audit.log_message(
            source=self.role,
            target=AgentRole.POLICY_EXPERT,
            data_contract="ValidationReport",
            detail=(
                f"rule={report.rule_id} tp={report.tp_count} "
                f"fp={report.fp_count} fn={report.fn_count}"
            ),
        )
        return report
