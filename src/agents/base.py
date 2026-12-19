"""Base agent class for the MDR harness — Claude Code Agent/Fork edition.

API 의존 없이 동작하는 "Prompt-as-Code" 패턴:
1. prepare()  — 로컬 도구 실행 → 결과 수집 → 프롬프트 조립
2. parse()    — fork 응답 텍스트 → Pydantic 모델 반환
3. run_tool() — 개별 도구 직접 실행 (외부에서 사용)

실제 LLM 호출(fork 생성)은 이 클래스가 하지 않습니다.
호출 측(harness.py 또는 사용자의 Claude Code 세션)이 prepare()로 프롬프트를
받아 fork를 실행하고, 응답을 parse()에 넘깁니다.
"""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any, Callable

from pydantic import BaseModel

from ..agent_prompts import PROFILES, AgentProfile
from ..governance.audit import AuditLogger
from ..models.enums import AgentRole
from ..output_parser import parse_and_validate
from ..prompt_builder import build_prompt

logger = logging.getLogger(__name__)

ToolHandler = Callable[[dict[str, Any]], dict[str, Any] | str]


class ToolResult(BaseModel):
    tool_name: str
    tool_input: dict[str, Any]
    result: dict[str, Any] | str


class PreparedPrompt(BaseModel):
    """prepare()가 반환하는 구조체."""
    agent_role: str
    model_preference: str
    prompt_text: str
    output_model_name: str
    tool_results: list[ToolResult] = []


class BaseAgent(ABC):
    """Prompt-as-Code 패턴 기반 에이전트.

    API 호출을 하지 않습니다. prepare() → fork → parse() 순서로 사용합니다.
    """

    role: AgentRole

    def __init__(self, audit_logger: AuditLogger | None = None):
        self._audit = audit_logger or AuditLogger()
        self._tool_handlers: dict[str, ToolHandler] = {}
        self._register_tool_handlers()

    @property
    def profile(self) -> AgentProfile:
        return PROFILES[self.role]

    @abstractmethod
    def get_tools(self) -> list[dict[str, Any]]:
        """이 에이전트가 사용할 수 있는 도구 정의 목록."""
        ...

    @abstractmethod
    def _register_tool_handlers(self) -> None:
        """도구 이름 → 핸들러 함수를 등록합니다."""
        ...

    @abstractmethod
    def _output_model(self) -> type[BaseModel]:
        """이 에이전트의 출력 Pydantic 모델 클래스."""
        ...

    def register_handler(self, tool_name: str, handler: ToolHandler) -> None:
        self._tool_handlers[tool_name] = handler

    # ------------------------------------------------------------------ #
    # Tool execution (로컬)
    # ------------------------------------------------------------------ #

    def run_tool(self, tool_name: str, tool_input: dict[str, Any]) -> str:
        """등록된 도구를 실행하고 결과를 JSON 문자열로 반환합니다."""
        handler = self._tool_handlers.get(tool_name)
        if not handler:
            error = {"error": f"Unknown tool: {tool_name}"}
            logger.warning("No handler for tool %s", tool_name)
            return json.dumps(error, ensure_ascii=False)

        self._audit.log_agent_call(
            self.role, f"tool:{tool_name} input_keys={list(tool_input.keys())}"
        )

        try:
            result = handler(tool_input)
        except Exception as exc:
            logger.error("Tool %s raised %s: %s", tool_name, type(exc).__name__, exc)
            result = {"error": str(exc)}

        if isinstance(result, str):
            return result
        return json.dumps(result, ensure_ascii=False, default=str)

    def run_tools_for_input(
        self, input_data: dict[str, Any]
    ) -> tuple[dict[str, Any], list[ToolResult]]:
        """입력 데이터에 따라 필요한 도구를 실행합니다.

        하위 클래스에서 오버라이드하여 도구 실행 순서를 정의합니다.
        기본 구현은 도구를 실행하지 않고 input_data를 그대로 반환합니다.
        """
        return input_data, []

    # ------------------------------------------------------------------ #
    # Prompt-as-Code: prepare → (외부 fork) → parse
    # ------------------------------------------------------------------ #

    def prepare(
        self,
        input_data: dict[str, Any],
        *,
        extra_instructions: str = "",
    ) -> PreparedPrompt:
        """로컬 도구 실행 후 fork용 프롬프트를 조립합니다.

        Returns
        -------
        PreparedPrompt
            agent_role, model_preference, prompt_text, tool_results 포함.
            호출 측은 prompt_text를 fork에 전달하고 응답을 parse()에 넘깁니다.
        """
        enriched_data, tool_results = self.run_tools_for_input(input_data)

        self._audit.log_agent_call(
            self.role,
            f"prepare: input_keys={list(enriched_data.keys())} "
            f"tools_run={len(tool_results)}",
        )

        prompt_text = build_prompt(
            system_prompt=self.profile.system_prompt,
            input_data=enriched_data,
            output_model=self._output_model(),
            soften_terms=self.profile.soften_terms,
            extra_instructions=extra_instructions,
        )

        return PreparedPrompt(
            agent_role=self.role.value,
            model_preference=self.profile.model_preference,
            prompt_text=prompt_text,
            output_model_name=self._output_model().__name__,
            tool_results=tool_results,
        )

    def parse(self, response_text: str) -> BaseModel:
        """fork 응답 텍스트를 Pydantic 모델로 파싱합니다."""
        model_cls = self._output_model()
        result = parse_and_validate(response_text, model_cls)
        self._audit.log_agent_call(
            self.role,
            f"parse: output_model={model_cls.__name__} success=True",
        )
        return result

    def reset(self) -> None:
        pass
