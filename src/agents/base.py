"""Base agent class for all MDR harness agents."""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any, Callable

from anthropic import Anthropic
from pydantic import BaseModel

from ..config import AgentConfig
from ..governance.audit import AuditLogger
from ..models.enums import AgentRole

logger = logging.getLogger(__name__)

ToolHandler = Callable[[dict[str, Any]], dict[str, Any] | str]


class AgentMessage(BaseModel):
    role: str
    content: str
    metadata: dict[str, Any] = {}


class ToolResult(BaseModel):
    tool_name: str
    tool_input: dict[str, Any]
    result: dict[str, Any] | str


class BaseAgent(ABC):
    """Base class for all MDR harness agents.

    Each agent has a role, a system prompt, tool definitions, and
    tool handlers. The agentic loop (_run_agentic_loop) sends tools
    to the LLM, executes tool_use responses via registered handlers,
    and feeds results back until the LLM produces a final text answer.
    """

    role: AgentRole
    system_prompt: str

    def __init__(
        self,
        config: AgentConfig | None = None,
        audit_logger: AuditLogger | None = None,
        client: Anthropic | None = None,
    ):
        self._config = config or AgentConfig()
        self._audit = audit_logger or AuditLogger()
        self._client = client or Anthropic()
        self._conversation: list[dict[str, Any]] = []
        self._tool_handlers: dict[str, ToolHandler] = {}
        self._register_tool_handlers()

    @abstractmethod
    def get_tools(self) -> list[dict[str, Any]]:
        """Return tool definitions available to this agent."""
        ...

    @abstractmethod
    def _register_tool_handlers(self) -> None:
        """Register tool name -> handler function mappings."""
        ...

    @abstractmethod
    async def process(self, input_data: dict[str, Any]) -> BaseModel:
        """Process input and return a typed output contract."""
        ...

    def register_handler(self, tool_name: str, handler: ToolHandler) -> None:
        self._tool_handlers[tool_name] = handler

    def _execute_tool(self, tool_name: str, tool_input: dict[str, Any]) -> str:
        """Execute a registered tool handler and return its result as JSON string."""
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

    def _run_agentic_loop(
        self,
        messages: list[dict[str, Any]],
        max_turns: int = 10,
    ) -> tuple[str, list[ToolResult]]:
        """Run the tool-use agentic loop.

        1. Call LLM with messages + tools
        2. If response contains tool_use blocks, execute each tool,
           append assistant message + tool results, loop back to 1
        3. If response is text-only (or stop_reason == "end_turn"),
           return accumulated text and tool execution history

        Returns (final_text, tool_results_history).
        """
        tools = self.get_tools()
        tool_history: list[ToolResult] = []

        for turn in range(max_turns):
            kwargs: dict[str, Any] = {
                "model": self._config.model,
                "max_tokens": self._config.max_tokens,
                "temperature": self._config.temperature,
                "system": self.system_prompt,
                "messages": messages,
            }
            if tools:
                kwargs["tools"] = tools

            self._audit.log_agent_call(
                self.role,
                f"loop_turn={turn} last_msg_role={messages[-1].get('role', '?')}"
            )

            response = self._client.messages.create(**kwargs)

            has_tool_use = any(b.type == "tool_use" for b in response.content)

            if not has_tool_use:
                text = "".join(b.text for b in response.content if b.type == "text")
                return text, tool_history

            # Build assistant message preserving all content blocks
            assistant_content = []
            tool_uses = []
            for block in response.content:
                if block.type == "text":
                    assistant_content.append({"type": "text", "text": block.text})
                elif block.type == "tool_use":
                    assistant_content.append({
                        "type": "tool_use",
                        "id": block.id,
                        "name": block.name,
                        "input": block.input,
                    })
                    tool_uses.append(block)

            messages.append({"role": "assistant", "content": assistant_content})

            # Execute each tool and build tool_result messages
            tool_results_content = []
            for block in tool_uses:
                result_str = self._execute_tool(block.name, block.input)
                tool_results_content.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": result_str,
                })
                tool_history.append(ToolResult(
                    tool_name=block.name,
                    tool_input=block.input,
                    result=result_str,
                ))

            messages.append({"role": "user", "content": tool_results_content})

        logger.warning("Agentic loop hit max_turns=%d for %s", max_turns, self.role)
        return "", tool_history

    def _call_llm(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> str:
        """Single-shot LLM call (text-only extraction, no tool loop).

        Use _run_agentic_loop() for tool-use workflows.
        """
        kwargs: dict[str, Any] = {
            "model": self._config.model,
            "max_tokens": self._config.max_tokens,
            "temperature": self._config.temperature,
            "system": self.system_prompt,
            "messages": messages,
        }
        if tools:
            kwargs["tools"] = tools

        self._audit.log_agent_call(self.role, messages[-1].get("content", "")[:200])
        response = self._client.messages.create(**kwargs)

        return "".join(b.text for b in response.content if b.type == "text")

    def _parse_json_response(self, text: str) -> dict[str, Any]:
        """Extract JSON from LLM response."""
        start = text.find("{")
        end = text.rfind("}") + 1
        if start == -1 or end == 0:
            start = text.find("[")
            end = text.rfind("]") + 1
        if start == -1 or end == 0:
            raise ValueError(f"No JSON found in response: {text[:200]}")
        return json.loads(text[start:end])

    def reset(self) -> None:
        self._conversation.clear()
