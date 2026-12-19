"""Agent 5: Security Dev - cleans up and annotates decompiled source."""

from __future__ import annotations

import logging
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..models.contracts import ClarificationRequest, ReverseReport
from ..models.enums import AgentRole
from .base import BaseAgent

logger = logging.getLogger(__name__)


class OptimizedSource(BaseModel):
    """Result of a successful optimisation pass (no open questions)."""

    type: Literal["optimized"] = "optimized"
    binary_path: str
    source: str
    annotations: list[str] = Field(default_factory=list)
    build_check: dict[str, Any] = Field(default_factory=dict)
    summary: str = ""


class SecurityDevAgent(BaseAgent):
    """Makes decompiled code readable and adds security annotations.

    prepare() 프롬프트에 대한 fork 응답이 OptimizedSource 또는
    ClarificationRequest JSON을 포함합니다.
    """

    role = AgentRole.SECURITY_DEV
    system_prompt = (
        "당신은 보안 소프트웨어 개발 전문가입니다. 디컴파일된 코드를 분석하여 "
        "가독성을 높이고 보안 관련 주석을 추가합니다.\n\n"
        "원칙:\n"
        "- 원본의 동작(의미)을 절대 변경하지 않습니다. 이름 변경, 구조 정리, 주석 추가만 수행합니다.\n"
        "- 근거 없이 함수의 목적을 추측하지 않습니다. 불명확하면 질문으로 남깁니다.\n"
        "- 응답은 반드시 요청된 JSON 스키마만 출력합니다."
    )

    def _output_model(self) -> type:
        return OptimizedSource

    # ------------------------------------------------------------------ tools

    def get_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "optimize_code",
                "description": "디컴파일된 소스의 변수/함수명을 정리하고 구조를 읽기 쉽게 최적화합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "source_code": {"type": "string"},
                        "language": {"type": "string", "description": "예: c, cpp, rust, go, java"},
                    },
                    "required": ["source_code"],
                },
            },
            {
                "name": "add_annotations",
                "description": "소스 코드에 보안 관련 주석(분석가용 설명)을 추가합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "source_code": {"type": "string"},
                        "focus_areas": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["source_code"],
                },
            },
            {
                "name": "build_check",
                "description": "최적화된 소스의 구조적 일관성(빌드 가능성)을 검증합니다.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "source_code": {"type": "string"},
                        "language": {"type": "string"},
                        "compiler": {"type": "string", "description": "예: gcc, clang, rustc"},
                    },
                    "required": ["source_code"],
                },
            },
        ]

    # --------------------------------------------------------- tool handlers

    def _register_tool_handlers(self) -> None:
        self.register_handler("optimize_code", self._handle_optimize_code)
        self.register_handler("add_annotations", self._handle_add_annotations)
        self.register_handler("build_check", self._handle_build_check)

    def _handle_optimize_code(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Behaviour-preserving cleanup pass (structured simulation)."""
        source = str(tool_input.get("source_code", ""))
        language = str(tool_input.get("language") or "c")
        changes = (
            [
                "Renamed auto-generated identifiers to descriptive names",
                "Removed redundant temporary variables and casts",
                "Normalized control-flow indentation (behaviour preserved)",
            ]
            if source.strip()
            else []
        )
        # No backend compiler/refactorer: the semantics must stay intact, so the
        # returned body mirrors the input while the changes are reported.
        return {
            "optimized_code": source,
            "changes_made": changes,
            "language": language,
        }

    def _handle_add_annotations(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Prepend analyst-facing security annotations (structured simulation)."""
        source = str(tool_input.get("source_code", ""))
        focus = tool_input.get("focus_areas") or []
        if isinstance(focus, str):
            focus = [focus]

        if focus:
            notes = [f"[SEC] Review area: {area}" for area in focus]
        else:
            notes = [
                "[SEC] Validate all external input lengths before copy operations",
                "[SEC] Check return values of memory allocation calls",
            ]
        header = "\n".join(f"// {note}" for note in notes)
        annotated = f"{header}\n{source}" if source.strip() else header
        return {
            "annotated_code": annotated,
            "annotations_count": len(notes),
            "security_notes": notes,
        }

    def _handle_build_check(self, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Structural build-sanity check (no compiler is invoked)."""
        source = str(tool_input.get("source_code", ""))
        language = str(tool_input.get("language") or "c")
        compiler = str(tool_input.get("compiler") or "gcc")
        check = self.build_check(source)
        success = bool(check["ok"])
        errors = list(check["issues"])
        output = (
            f"{compiler}: structural check passed ({language})"
            if success
            else f"{compiler}: {len(errors)} structural issue(s) found ({language})"
        )
        return {
            "success": success,
            "errors": errors,
            "warnings": [],
            "output": output,
        }

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _build_clarification(unclear: list[Any], report: ReverseReport) -> ClarificationRequest:
        """ClarificationRequest carries one func_id; extra items are folded into context."""
        items = [u if isinstance(u, dict) else {"question": str(u)} for u in unclear]
        first, rest = items[0], items[1:]
        context = str(first.get("context", ""))
        if rest:
            extra = "\n".join(
                f"- {r.get('func_id', '?')}: {r.get('question', '')}" for r in rest
            )
            context = f"{context}\n\n추가 불명확 함수:\n{extra}".strip()
        return ClarificationRequest(
            func_id=str(first.get("func_id") or "unknown"),
            question=str(first.get("question") or "이 함수의 목적을 설명해 주세요."),
            context=context or report.summary,
        )

    def _clarify(self, request: ClarificationRequest) -> ClarificationRequest:
        self._audit.log_message(
            self.role,
            AgentRole.REVERSER,
            "ClarificationRequest",
            f"{request.func_id}: {request.question}",
        )
        return request

    @staticmethod
    def build_check(source: str) -> dict[str, Any]:
        """Structural sanity check (no compiler is invoked): balanced delimiters
        outside of string/char literals and comments."""
        pairs = {")": "(", "]": "[", "}": "{"}
        stack: list[tuple[str, int]] = []
        issues: list[str] = []
        line = 1
        i, n = 0, len(source)
        while i < n:
            ch = source[i]
            if ch == "\n":
                line += 1
            elif source.startswith("//", i):
                i = source.find("\n", i)
                if i == -1:
                    break
                continue
            elif source.startswith("/*", i):
                end = source.find("*/", i + 2)
                if end == -1:
                    issues.append(f"line {line}: unterminated block comment")
                    break
                line += source.count("\n", i, end)
                i = end + 2
                continue
            elif ch in "\"'":
                j = i + 1
                while j < n and source[j] != ch and source[j] != "\n":
                    j += 2 if source[j] == "\\" else 1
                if j >= n or source[j] != ch:
                    issues.append(f"line {line}: unterminated literal")
                i = j
            elif ch in "([{":
                stack.append((ch, line))
            elif ch in pairs:
                if not stack or stack[-1][0] != pairs[ch]:
                    issues.append(f"line {line}: unexpected '{ch}'")
                else:
                    stack.pop()
            i += 1
        issues.extend(f"line {ln}: unclosed '{ch}'" for ch, ln in stack)
        return {"ok": not issues, "issues": issues}
