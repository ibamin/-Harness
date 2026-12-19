from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Priority(StrEnum):
    URGENT = "urgent"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


class RuleFormat(StrEnum):
    SIGMA = "sigma"
    EQL = "eql"
    YARA = "yara"


class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    ESCALATED = "escalated"


class AgentRole(StrEnum):
    THREAT_ANALYST = "threat_analyst"
    REVERSER = "reverser"
    WEB_SECURITY = "web_security"
    POLICY_EXPERT = "policy_expert"
    SECURITY_DEV = "security_dev"
    ORCHESTRATOR = "orchestrator"
