"""Reverse Engineering agent (Agent 2).

Decompiles a binary, analyzes its structure (functions, call graph), and
identifies notable logic and suspicious patterns for the detection /
development pipeline. Also answers targeted follow-up questions about a
specific function via a ClarificationRequest.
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
    ClarificationRequest,
    FunctionMapping,
    ReverseReport,
)
from ..models.enums import AgentRole
from .base import BaseAgent, ToolResult

logger = logging.getLogger(__name__)


SYSTEM_PROMPT = """당신은 리버스 엔지니어링 전문가입니다. 바이너리를 디컴파일하여 \
구조, 함수 흐름, 호출 관계를 분석합니다.

원칙:
- 디컴파일 결과를 바탕으로 주요 로직과 데이터 흐름을 설명합니다.
- 함수별로 주소, 이름, 역할을 정리하고 의심스러운 패턴(동적 API 해석, \
문자열 난독화, 안티디버깅, 지속성 설치 등)을 표시합니다.
- 함수 간 호출 그래프를 구성하여 실행 흐름을 드러냅니다.
- 후속 질문(ClarificationRequest)에는 지정된 함수에 집중하여 상세히 답합니다.
- 격리된 분석 환경에서만 작업하며, 바이너리를 실행하지 않고 정적으로 분석합니다.

출력은 항상 요청된 스키마에 맞는 단일 JSON 객체로만 응답합니다."""


class ReverserAgent(BaseAgent):
    """Agent 2: static binary analysis."""

    role = AgentRole.REVERSER
    system_prompt = SYSTEM_PROMPT

    def __init__(
        self,
        config: AgentConfig | None = None,
        audit_logger: AuditLogger | None = None,
        client: Any | None = None,
        sandbox: SandboxConfig | None = None,
    ):
        super().__init__(config=config, audit_logger=audit_logger, client=client)
        self._sandbox = sandbox or SandboxConfig.for_reverser()

    # ------------------------------------------------------------------ tools
    def get_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "decompile",
                "description": (
                    "바이너리를 디컴파일하여 의사 C 코드와 디스어셈블리를 생성한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "binary_path": {
                            "type": "string",
                            "description": "분석 대상 바이너리 경로.",
                        },
                        "target_arch": {
                            "type": "string",
                            "description": "아키텍처 힌트(예: x86_64, arm64). 선택.",
                        },
                    },
                    "required": ["binary_path"],
                },
            },
            {
                "name": "analyze_functions",
                "description": (
                    "디컴파일된 함수들을 분석하여 역할, 의심 여부, 특이사항을 정리한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "binary_path": {"type": "string"},
                        "func_id": {
                            "type": "string",
                            "description": "특정 함수에 집중할 경우의 함수 식별자(주소/이름). 선택.",
                        },
                    },
                    "required": ["binary_path"],
                },
            },
            {
                "name": "extract_call_graph",
                "description": (
                    "함수 간 호출 관계를 추출하여 호출 그래프(caller -> callees)를 구성한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "binary_path": {"type": "string"},
                        "root_func": {
                            "type": "string",
                            "description": "그래프 루트 함수(예: entry, main). 선택.",
                        },
                    },
                    "required": ["binary_path"],
                },
            },
            {
                "name": "windbg_debug",
                "description": (
                    "WinDbg MCP를 통해 Windows 바이너리의 동적 디버깅 세션을 수행한다. "
                    "브레이크포인트 설정, 메모리 덤프, 레지스터 조회, 스택 트레이스 등을 지원한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "binary_path": {
                            "type": "string",
                            "description": "디버깅 대상 PE 바이너리 경로.",
                        },
                        "command": {
                            "type": "string",
                            "description": "WinDbg 명령어 (예: bp, g, k, r, db, !analyze).",
                        },
                        "breakpoints": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "설정할 브레이크포인트 목록 (주소 또는 심볼).",
                        },
                    },
                    "required": ["binary_path", "command"],
                },
            },
            {
                "name": "gdb_debug",
                "description": (
                    "GDB MCP를 통해 Linux/ELF 바이너리의 동적 디버깅 세션을 수행한다. "
                    "브레이크포인트, 메모리 검사, 레지스터, 백트레이스 등을 지원한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "binary_path": {
                            "type": "string",
                            "description": "디버깅 대상 ELF 바이너리 경로.",
                        },
                        "command": {
                            "type": "string",
                            "description": "GDB 명령어 (예: break, run, bt, info registers, x/).",
                        },
                        "breakpoints": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "설정할 브레이크포인트 목록 (주소 또는 심볼).",
                        },
                    },
                    "required": ["binary_path", "command"],
                },
            },
        ]

    # --------------------------------------------------------- tool handlers
    def _register_tool_handlers(self) -> None:
        self.register_handler("decompile", self._handle_decompile)
        self.register_handler("analyze_functions", self._handle_analyze_functions)
        self.register_handler("extract_call_graph", self._handle_extract_call_graph)
        self.register_handler("windbg_debug", self._handle_windbg_debug)
        self.register_handler("gdb_debug", self._handle_gdb_debug)

    @staticmethod
    def _seed(value: str) -> int:
        """Stable per-input seed so simulated results are reproducible."""
        return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:8], 16)

    def _simulated_functions(self, binary_path: str) -> list[dict[str, Any]]:
        """Shared simulated function table (no real decompiler attached)."""
        base = 0x401000 + (self._seed(binary_path) % 0x40) * 0x10
        layout = [
            # name, size, calls_to, suspicious, notes
            ("entry", 64, ["main"], False, "CRT 진입점"),
            ("main", 312, ["init_config", "resolve_imports", "install_startup",
                           "network_loop"], False, "주 실행 흐름"),
            ("init_config", 148, ["decode_string"], False, "설정 로드"),
            ("decode_string", 96, [], True, "XOR 기반 문자열 복호화 루틴"),
            ("resolve_imports", 220, ["decode_string"], True,
             "해시 기반 동적 API 해석"),
            ("install_startup", 184, ["decode_string"], True,
             "레지스트리 Run 키 등록(지속성)"),
            ("network_loop", 402, ["decode_string"], True,
             "주기적 외부 통신 루프"),
        ]
        functions: list[dict[str, Any]] = []
        offset = 0
        for name, size, calls_to, suspicious, notes in layout:
            functions.append(
                {
                    "address": f"0x{base + offset:08x}",
                    "name": name,
                    "size_bytes": size,
                    "calls_to": list(calls_to),
                    "called_by": [],
                    "suspicious": suspicious,
                    "notes": notes,
                }
            )
            offset += (size + 0xF) & ~0xF
        by_name = {f["name"]: f for f in functions}
        for func in functions:
            for callee in func["calls_to"]:
                by_name[callee]["called_by"].append(func["name"])
        return functions

    def _handle_decompile(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated static decompilation."""
        binary_path = str(input.get("binary_path", ""))
        if not binary_path:
            return {"error": "binary_path is required"}
        options = input.get("options") or {}
        arch = (
            input.get("target_arch")
            or (options.get("target_arch") if isinstance(options, dict) else None)
            or "x86_64"
        )
        functions = self._simulated_functions(binary_path)
        preview = (
            "int main(int argc, char **argv) {\n"
            "    cfg_t *cfg = init_config();\n"
            "    resolve_imports(cfg);        /* hash-based API lookup */\n"
            "    install_startup(cfg);        /* HKCU\\...\\Run */\n"
            "    return network_loop(cfg);    /* periodic outbound requests */\n"
            "}\n"
        )
        return {
            "binary_path": binary_path,
            "target_arch": arch,
            "options": options,
            "language_detected": "C/C++ (MSVC)",
            "functions_found": len(functions),
            "decompiled_preview": preview,
            "simulated": True,
        }

    def _handle_analyze_functions(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated per-function analysis; optionally focused on ``func_id``."""
        binary_path = str(input.get("binary_path", ""))
        func_id = str(input.get("func_id") or "")
        if not binary_path and not func_id:
            return {"error": "binary_path or func_id is required"}

        functions = self._simulated_functions(binary_path or func_id)
        if func_id:
            focused = [
                f for f in functions
                if func_id.lower() in (f["name"].lower(), f["address"].lower())
            ]
            if not focused:
                # Unknown identifier: report it as a single unresolved function.
                is_addr = func_id.lower().startswith("0x")
                focused = [
                    {
                        "address": func_id if is_addr else "0x00000000",
                        "name": f"sub_{func_id[2:]}" if is_addr else func_id,
                        "size_bytes": 0,
                        "calls_to": [],
                        "called_by": [],
                        "suspicious": False,
                        "notes": "함수 테이블에서 식별자를 찾지 못함",
                    }
                ]
            functions = focused

        return {
            "binary_path": binary_path,
            "func_id": func_id or None,
            "functions": functions,
            "suspicious_count": sum(1 for f in functions if f["suspicious"]),
            "simulated": True,
        }

    def _handle_extract_call_graph(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated call-graph extraction."""
        binary_path = str(input.get("binary_path", ""))
        if not binary_path:
            return {"error": "binary_path is required"}
        functions = self._simulated_functions(binary_path)
        edges = [
            {"caller": f["name"], "callee": callee}
            for f in functions
            for callee in f["calls_to"]
        ]
        root = str(input.get("root_func") or "")
        names = {f["name"] for f in functions}
        if root and root in names:
            # Restrict to the subgraph reachable from the requested root.
            reachable, stack = {root}, [root]
            while stack:
                current = stack.pop()
                for edge in edges:
                    if edge["caller"] == current and edge["callee"] not in reachable:
                        reachable.add(edge["callee"])
                        stack.append(edge["callee"])
            edges = [e for e in edges if e["caller"] in reachable]
            nodes, entry_points = len(reachable), [root]
        else:
            nodes = len(functions)
            entry_points = [f["name"] for f in functions if not f["called_by"]]
        return {
            "binary_path": binary_path,
            "nodes": nodes,
            "edges": edges,
            "entry_points": entry_points,
            "simulated": True,
        }

    def _handle_windbg_debug(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated WinDbg MCP debugging session for Windows PE binaries."""
        binary_path = str(input.get("binary_path", ""))
        command = str(input.get("command", ""))
        breakpoints = input.get("breakpoints") or []

        if not binary_path:
            return {"error": "binary_path is required"}
        if not command:
            return {"error": "command is required"}

        cmd_lower = command.strip().lower()
        if cmd_lower.startswith("k"):
            output = (
                "ChildEBP RetAddr\n"
                "0019fe00 00401234 sample!main+0x42\n"
                "0019fe40 00401100 sample!init_config+0x1a\n"
                "0019fe80 004010b0 sample!entry+0x10\n"
                "0019fec0 7c817077 kernel32!BaseProcessStartThunk+0x23"
            )
        elif cmd_lower.startswith("r"):
            output = (
                "eax=00000001 ebx=7ffd4000 ecx=00000000 edx=7c90e514\n"
                "esi=00000000 edi=00000000 eip=00401234 esp=0019fe00\n"
                "ebp=0019fe40 efl=00000246"
            )
        elif cmd_lower.startswith("db") or cmd_lower.startswith("x/"):
            output = (
                "00401234  4d 5a 90 00 03 00 00 00-04 00 00 00 ff ff 00 00  MZ..............\n"
                "00401244  b8 00 00 00 00 00 00 00-40 00 00 00 00 00 00 00  ........@......."
            )
        elif cmd_lower.startswith("bp") or cmd_lower.startswith("bu"):
            output = f"Breakpoint 0 set at {command.split()[-1] if len(command.split()) > 1 else '0x00401000'}"
        elif cmd_lower == "g":
            output = "Breakpoint 0 hit\nsample!main+0x42:\n00401234 8bec mov ebp,esp"
        elif cmd_lower.startswith("!analyze"):
            output = (
                "FAULTING_IP: sample!network_loop+0x1a\n"
                "EXCEPTION_RECORD: (.exr -1)\n"
                "DEFAULT_BUCKET_ID: APPLICATION_FAULT\n"
                "PROCESS_NAME: sample.exe\n"
                "STACK_TEXT: sample!network_loop -> sample!decode_string -> ntdll!RtlAllocateHeap"
            )
        else:
            output = f"Command '{command}' executed successfully."

        return {
            "binary_path": binary_path,
            "debugger": "windbg_mcp",
            "command": command,
            "breakpoints_set": breakpoints,
            "output": output,
            "simulated": True,
        }

    def _handle_gdb_debug(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated GDB MCP debugging session for Linux ELF binaries."""
        binary_path = str(input.get("binary_path", ""))
        command = str(input.get("command", ""))
        breakpoints = input.get("breakpoints") or []

        if not binary_path:
            return {"error": "binary_path is required"}
        if not command:
            return {"error": "command is required"}

        cmd_lower = command.strip().lower()
        if cmd_lower.startswith("bt") or cmd_lower == "backtrace":
            output = (
                "#0  0x0000000000401234 in network_loop (cfg=0x7fffffffe100) at main.c:142\n"
                "#1  0x00000000004010b0 in main (argc=1, argv=0x7fffffffe2f8) at main.c:42\n"
                "#2  0x00007ffff7a2d840 in __libc_start_main () from /lib/x86_64-linux-gnu/libc.so.6"
            )
        elif cmd_lower.startswith("info reg"):
            output = (
                "rax            0x1                 1\n"
                "rbx            0x0                 0\n"
                "rcx            0x7fffffffe100      140737488347392\n"
                "rdx            0x0                 0\n"
                "rsi            0x7fffffffe2f8      140737488347896\n"
                "rdi            0x1                 1\n"
                "rip            0x401234            0x401234 <network_loop+26>\n"
                "rsp            0x7fffffffe0e0      0x7fffffffe0e0"
            )
        elif cmd_lower.startswith("x/"):
            output = (
                "0x401234 <network_loop+26>:  0x48    0x89    0xe5    0x48\n"
                "0x401238 <network_loop+30>:  0x83    0xec    0x20    0x48"
            )
        elif cmd_lower.startswith("break") or cmd_lower.startswith("b "):
            target = command.split()[-1] if len(command.split()) > 1 else "main"
            output = f"Breakpoint 1 at 0x401234: file main.c, line 42. ({target})"
        elif cmd_lower == "run" or cmd_lower.startswith("r "):
            output = (
                "Starting program: " + binary_path + "\n"
                "Breakpoint 1, main (argc=1, argv=0x7fffffffe2f8) at main.c:42\n"
                "42\t    cfg_t *cfg = init_config();"
            )
        elif cmd_lower.startswith("disas"):
            output = (
                "Dump of assembler code for function main:\n"
                "   0x00401080 <+0>:     push   rbp\n"
                "   0x00401081 <+1>:     mov    rbp,rsp\n"
                "   0x00401084 <+4>:     sub    rsp,0x20\n"
                "   0x00401088 <+8>:     call   0x401100 <init_config>\n"
                "   0x0040108d <+13>:    call   0x401180 <resolve_imports>\n"
                "   0x00401092 <+18>:    call   0x401200 <install_startup>\n"
                "   0x00401097 <+23>:    call   0x401280 <network_loop>\n"
                "End of assembler dump."
            )
        else:
            output = f"Command '{command}' executed successfully."

        return {
            "binary_path": binary_path,
            "debugger": "gdb_mcp",
            "command": command,
            "breakpoints_set": breakpoints,
            "output": output,
            "simulated": True,
        }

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

    def _reverse_data_from_tools(
        self, binary_path: str, tool_history: list[ToolResult]
    ) -> dict[str, Any]:
        """Build ReverseReport-shaped data from tool results when the LLM
        produced no usable final text."""
        if not tool_history:
            return {}
        decompiled = self._last_tool_result(tool_history, "decompile")
        analyzed = self._last_tool_result(tool_history, "analyze_functions")
        graph = self._last_tool_result(tool_history, "extract_call_graph")

        func_map: dict[str, dict[str, Any]] = {}
        suspicious_logic: list[str] = []
        for func in analyzed.get("functions", []):
            if not isinstance(func, dict) or not func.get("name"):
                continue
            func_map[func["name"]] = {
                "address": str(func.get("address", "")),
                "name": func["name"],
                "decompiled": "",
                "suspicious": bool(func.get("suspicious", False)),
                "notes": str(func.get("notes", "")),
            }
            if func.get("suspicious"):
                suspicious_logic.append(
                    f"{func['name']}@{func.get('address', '?')}: "
                    f"{func.get('notes') or '의심 패턴'}"
                )

        call_graph: dict[str, list[str]] = {}
        for edge in graph.get("edges", []):
            if isinstance(edge, dict) and edge.get("caller") and edge.get("callee"):
                call_graph.setdefault(edge["caller"], []).append(edge["callee"])

        return {
            "binary_path": (
                decompiled.get("binary_path")
                or analyzed.get("binary_path")
                or graph.get("binary_path")
                or binary_path
            ),
            "decompiled_code": decompiled.get("decompiled_preview", ""),
            "func_map": func_map,
            "call_graph": call_graph,
            "suspicious_logic": suspicious_logic,
            "summary": (
                "LLM 최종 응답이 없어 도구 실행 결과"
                f"({len(tool_history)}건)를 기반으로 구성한 보고서입니다."
            ),
        }

    def _run_and_parse(
        self, messages: list[dict[str, Any]], binary_path: str, label: str
    ) -> dict[str, Any]:
        """Run the agentic loop and return parsed report data, falling back
        to tool-history-derived data when the final text is empty/unparseable."""
        raw, tool_history = self._run_agentic_loop(messages)

        if not raw.strip():
            logger.warning(
                "Empty final text (%s); falling back to %d tool result(s).",
                label, len(tool_history),
            )
            data = self._reverse_data_from_tools(binary_path, tool_history)
        else:
            try:
                data = self._parse_json_response(raw)
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Failed to parse %s JSON (%s); using tool-history fallback.",
                    label, exc,
                )
                data = self._reverse_data_from_tools(binary_path, tool_history)
        return data if isinstance(data, dict) else {}

    # ---------------------------------------------------------------- process
    async def process(self, input_data: dict[str, Any]) -> BaseModel:
        """Dispatch to full-analysis or clarification mode.

        - ``binary_path`` present  -> ReverseReport (full analysis)
        - ``func_id`` present      -> ReverseReport (function-focused answer)
        """
        if isinstance(input_data, ClarificationRequest):
            return await self._clarify(input_data)
        if isinstance(input_data, BaseModel):
            input_data = input_data.model_dump()

        if "func_id" in input_data and "binary_path" not in input_data:
            return await self._clarify(ClarificationRequest(**input_data))
        if "binary_path" in input_data:
            return await self._analyze_binary(input_data)

        raise ValueError(
            "ReverserAgent.process requires either 'binary_path' (analysis) "
            "or 'func_id' (clarification) in input_data."
        )

    # --------------------------------------------------------- analysis mode
    async def _analyze_binary(self, input_data: dict[str, Any]) -> ReverseReport:
        binary_path = input_data["binary_path"]
        purpose = input_data.get("analysis_purpose", "탐지/개발 파이프라인 지원")

        self._audit.log_agent_call(
            self.role, f"analyze binary={binary_path} purpose={purpose}"
        )

        prompt = (
            "아래 바이너리를 정적으로 디컴파일/분석한 결과를 보고하세요.\n\n"
            f"- binary_path: {binary_path}\n"
            f"- analysis_purpose: {purpose}\n"
            f"- 샌드박스: isolation={self._sandbox.isolation}, "
            f"network={self._sandbox.network}\n\n"
            "주요 로직, 함수 맵, 호출 그래프, 의심 패턴을 정리하세요.\n\n"
            "다음 JSON 스키마에 정확히 맞춰 단일 JSON 객체로만 응답하세요:\n"
            "{\n"
            '  "binary_path": str,\n'
            '  "decompiled_code": str,          // 핵심 의사코드 발췌\n'
            '  "func_map": {                    // key = 함수 식별자\n'
            '     "<func_id>": {"address": str, "name": str, "decompiled": str,\n'
            '                   "suspicious": bool, "notes": str}\n'
            "  },\n"
            '  "call_graph": { "<caller>": ["<callee>", ...] },\n'
            '  "suspicious_logic": [str],\n'
            '  "summary": str                   // 한국어 요약\n'
            "}\n"
        )

        messages = [{"role": "user", "content": prompt}]
        data = self._run_and_parse(messages, binary_path, "reverse")

        report = self._build_reverse_report(binary_path, data)

        self._audit.log_message(
            source=self.role,
            target=AgentRole.SECURITY_DEV,
            data_contract="ReverseReport",
            detail=f"binary={binary_path} funcs={len(report.func_map)}",
        )
        return report

    # ----------------------------------------------------- clarification mode
    async def _clarify(self, request: ClarificationRequest) -> ReverseReport:
        self._audit.log_agent_call(
            self.role, f"clarify func={request.func_id} q={request.question[:80]}"
        )

        prompt = (
            "개발 에이전트의 후속 질문입니다. 지정된 함수에 집중하여 상세히 답하세요.\n\n"
            f"- func_id: {request.func_id}\n"
            f"- question: {request.question}\n"
            f"- context: {request.context or '없음'}\n\n"
            "해당 함수의 디컴파일 상세, 역할, 의심 여부, 호출 관계를 보고하세요.\n\n"
            "다음 JSON 스키마에 정확히 맞춰 단일 JSON 객체로만 응답하세요:\n"
            "{\n"
            '  "binary_path": str,\n'
            '  "decompiled_code": str,\n'
            '  "func_map": {\n'
            f'     "{request.func_id}": {{"address": str, "name": str,\n'
            '          "decompiled": str, "suspicious": bool, "notes": str}\n'
            "  },\n"
            '  "call_graph": { "<caller>": ["<callee>", ...] },\n'
            '  "suspicious_logic": [str],\n'
            '  "summary": str                   // 질문에 대한 답변 요약\n'
            "}\n"
        )

        messages = [{"role": "user", "content": prompt}]
        data = self._run_and_parse(messages, request.context or "", "clarification")

        report = self._build_reverse_report(
            data.get("binary_path", request.context or ""), data
        )

        self._audit.log_message(
            source=self.role,
            target=AgentRole.SECURITY_DEV,
            data_contract="ReverseReport",
            detail=f"clarify func={request.func_id}",
        )
        return report

    # --------------------------------------------------------------- helpers
    def _build_reverse_report(
        self, binary_path: str, data: dict[str, Any]
    ) -> ReverseReport:
        func_map: dict[str, FunctionMapping] = {}
        for key, val in (data.get("func_map") or {}).items():
            if not isinstance(val, dict):
                continue
            try:
                func_map[str(key)] = FunctionMapping(**val)
            except ValidationError as exc:
                logger.debug("skip malformed FunctionMapping %s: %s", key, exc)

        call_graph: dict[str, list[str]] = {}
        for caller, callees in (data.get("call_graph") or {}).items():
            if isinstance(callees, list):
                call_graph[str(caller)] = [str(c) for c in callees]

        return ReverseReport(
            binary_path=data.get("binary_path") or binary_path,
            decompiled_code=data.get("decompiled_code", ""),
            func_map=func_map,
            call_graph=call_graph,
            suspicious_logic=list(data.get("suspicious_logic", [])),
            summary=data.get("summary", ""),
        )
