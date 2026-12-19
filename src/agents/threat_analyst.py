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
        audit_logger: AuditLogger | None = None,
        sandbox: SandboxConfig | None = None,
    ):
        super().__init__(audit_logger=audit_logger)
        self._sandbox = sandbox or SandboxConfig.for_threat_analyst()

    def _output_model(self) -> type[BaseModel]:
        return BehaviorReport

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

    # ---------------------------------------------------------------- helpers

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

