"""Audit logging for all inter-agent communication."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..models.enums import AgentRole

logger = logging.getLogger(__name__)


class AuditEntry:
    __slots__ = ("timestamp", "source", "target", "action", "detail", "data_contract")

    def __init__(
        self,
        source: str,
        action: str,
        detail: str = "",
        target: str = "",
        data_contract: str = "",
    ):
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.source = source
        self.target = target
        self.action = action
        self.detail = detail
        self.data_contract = data_contract

    def to_dict(self) -> dict[str, str]:
        return {
            "timestamp": self.timestamp,
            "source": self.source,
            "target": self.target,
            "action": self.action,
            "detail": self.detail,
            "data_contract": self.data_contract,
        }


class AuditLogger:
    """Records all inter-agent messages and actions."""

    def __init__(self, log_dir: Path | None = None):
        self._entries: list[AuditEntry] = []
        self._log_dir = log_dir

    def log_agent_call(self, agent: AgentRole | str, detail: str = "") -> None:
        entry = AuditEntry(source=str(agent), action="llm_call", detail=detail)
        self._entries.append(entry)
        logger.info("AUDIT [%s] llm_call: %s", agent, detail[:100])

    def log_message(
        self,
        source: AgentRole | str,
        target: AgentRole | str,
        data_contract: str,
        detail: str = "",
    ) -> None:
        entry = AuditEntry(
            source=str(source),
            target=str(target),
            action="message",
            detail=detail,
            data_contract=data_contract,
        )
        self._entries.append(entry)
        logger.info(
            "AUDIT [%s -> %s] %s: %s", source, target, data_contract, detail[:100]
        )

    def log_approval(self, agent: AgentRole | str, action: str, approved: bool) -> None:
        entry = AuditEntry(
            source=str(agent),
            action="approval_gate",
            detail=f"{action} -> {'APPROVED' if approved else 'DENIED'}",
        )
        self._entries.append(entry)

    def log_escalation(self, agent: AgentRole | str, reason: str) -> None:
        entry = AuditEntry(source=str(agent), action="escalation", detail=reason)
        self._entries.append(entry)
        logger.warning("AUDIT [%s] ESCALATION: %s", agent, reason)

    def get_entries(self) -> list[dict[str, str]]:
        return [e.to_dict() for e in self._entries]

    def export(self, path: Path | None = None) -> str:
        data = self.get_entries()
        output = json.dumps(data, indent=2, ensure_ascii=False)
        if path:
            path.write_text(output, encoding="utf-8")
        return output
