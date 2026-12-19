"""Harness configuration."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FeedbackLoopConfig:
    max_fp_rate: float = 0.05
    max_fn_rate: float = 0.03
    max_iterations: int = 5
    min_test_samples: int = 30


@dataclass
class AgentConfig:
    model: str = "claude-fable-5-2"
    max_tokens: int = 8192
    temperature: float = 0.2


@dataclass
class HarnessConfig:
    feedback_loop: FeedbackLoopConfig = field(default_factory=FeedbackLoopConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    audit_log_retention_days: int = 30
    require_human_approval: bool = True
