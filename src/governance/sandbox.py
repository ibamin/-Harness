"""Sandbox isolation configuration for agent execution environments."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class IsolationLevel(StrEnum):
    VM = "vm"
    CONTAINER = "container"
    HOST_READONLY = "host_readonly"
    HOST = "host"


class NetworkPolicy(StrEnum):
    ISOLATED = "isolated"
    INTERNAL_ONLY = "internal_only"
    SCOPED = "scoped"
    FULL = "full"


@dataclass
class SandboxConfig:
    isolation: IsolationLevel
    network: NetworkPolicy
    cpu_cores: int = 2
    memory_gb: int = 4
    snapshot_enabled: bool = False
    max_execution_sec: int = 300
    allowed_hosts: list[str] = field(default_factory=list)

    @classmethod
    def for_threat_analyst(cls) -> SandboxConfig:
        return cls(
            isolation=IsolationLevel.VM,
            network=NetworkPolicy.ISOLATED,
            cpu_cores=4,
            memory_gb=8,
            snapshot_enabled=True,
            max_execution_sec=600,
        )

    @classmethod
    def for_reverser(cls) -> SandboxConfig:
        return cls(
            isolation=IsolationLevel.CONTAINER,
            network=NetworkPolicy.INTERNAL_ONLY,
            cpu_cores=4,
            memory_gb=8,
        )

    @classmethod
    def for_web_security(cls, target_hosts: list[str] | None = None) -> SandboxConfig:
        return cls(
            isolation=IsolationLevel.CONTAINER,
            network=NetworkPolicy.SCOPED,
            allowed_hosts=target_hosts or [],
        )

    @classmethod
    def for_policy_expert(cls) -> SandboxConfig:
        return cls(
            isolation=IsolationLevel.HOST_READONLY,
            network=NetworkPolicy.SCOPED,
            allowed_hosts=["siem-api", "edr-api"],
        )

    @classmethod
    def for_security_dev(cls) -> SandboxConfig:
        return cls(
            isolation=IsolationLevel.CONTAINER,
            network=NetworkPolicy.INTERNAL_ONLY,
            cpu_cores=4,
            memory_gb=8,
        )

    @classmethod
    def for_orchestrator(cls) -> SandboxConfig:
        return cls(
            isolation=IsolationLevel.HOST,
            network=NetworkPolicy.FULL,
        )
