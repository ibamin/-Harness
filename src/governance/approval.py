"""Human approval gates for critical actions."""

from __future__ import annotations

import logging
from typing import Callable

from ..models.enums import AgentRole

logger = logging.getLogger(__name__)


class ApprovalGate:
    """Requires human confirmation before critical actions.

    Actions that require approval:
    - Detection rule deployment to production
    - Web scan execution against targets
    - Binary execution in sandbox
    - Final report generation
    """

    def __init__(
        self,
        require_approval: bool = True,
        approval_callback: Callable[[str, str], bool] | None = None,
        auto_approve_in_test: bool = False,
    ):
        self._require = require_approval
        self._callback = approval_callback
        self._auto_approve = auto_approve_in_test

    def request_approval(self, agent: AgentRole | str, action: str, detail: str = "") -> bool:
        if not self._require or self._auto_approve:
            logger.info("APPROVAL auto-approved: [%s] %s", agent, action)
            return True

        if self._callback:
            approved = self._callback(action, detail)
        else:
            approved = self._prompt_console(agent, action, detail)

        level = logging.INFO if approved else logging.WARNING
        logger.log(level, "APPROVAL [%s] %s -> %s", agent, action, "APPROVED" if approved else "DENIED")
        return approved

    @staticmethod
    def _prompt_console(agent: AgentRole | str, action: str, detail: str) -> bool:
        print(f"\n{'='*60}")
        print(f"  APPROVAL REQUIRED")
        print(f"  Agent:  {agent}")
        print(f"  Action: {action}")
        if detail:
            print(f"  Detail: {detail}")
        print(f"{'='*60}")
        response = input("  Approve? [y/N]: ").strip().lower()
        return response in ("y", "yes")
