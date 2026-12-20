"""Core data models for Workspace Ops Agent."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class RiskTier(str, Enum):
    """Risk classification for workspace tool actions."""

    READ_ONLY = "read_only"
    LOCAL_WRITE = "local_write"
    EXTERNAL_SEND = "external_send"


class PolicyAction(str, Enum):
    """Outcome of evaluating a tool call against the security policy."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


@dataclass(frozen=True)
class ToolCall:
    """Structured tool invocation requested by the LLM."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ToolResult:
    """Result returned from executing a tool."""

    tool_call_id: str
    tool_name: str
    success: bool
    output: dict[str, Any]
    untrusted_data: bool = False
    source_label: str | None = None
    error: str | None = None
    injection_findings: list[InjectionFinding] = field(default_factory=list)


@dataclass(frozen=True)
class InjectionFinding:
    """Suspicious pattern detected in untrusted data or outbound payload."""

    rule_id: str
    severity: str  # "low" | "medium" | "high"
    description: str
    matched_excerpt: str


@dataclass(frozen=True)
class PolicyDecision:
    """Decision returned by the PolicyEngine for a proposed ToolCall."""

    action: PolicyAction
    risk_tier: RiskTier
    reason: str
    warnings: tuple[str, ...] = ()
    effective_arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ApprovalRequest:
    """Human-in-the-loop approval prompt payload."""

    request_id: str
    session_id: str
    tool_name: str
    arguments: dict[str, Any]
    args_digest: str
    risk_tier: RiskTier
    reason: str
    tainted_session: bool
    taint_sources: tuple[str, ...]
    warnings: tuple[str, ...]
    created_at: str


@dataclass(frozen=True)
class ApprovalToken:
    """Cryptographically bound approval token tied to exact tool & arguments."""

    request_id: str
    session_id: str
    tool_name: str
    args_digest: str
    nonce: str
    issued_at: float
    expires_at: float
    signature: str
    approved_by: str = "human_operator"


@dataclass
class ApprovalOutcome:
    """Result of the human approval step (approved, edited, or rejected)."""

    approved: bool
    token: ApprovalToken | None = None
    effective_arguments: dict[str, Any] | None = None
    rejection_reason: str | None = None
    was_edited: bool = False


@dataclass
class SessionSecurityState:
    """Tracks provenance and taint across a single agent conversation."""

    session_id: str
    spotlight_nonce: str
    tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    injection_findings: list[InjectionFinding] = field(default_factory=list)
    actions_executed: int = 0
    external_sends_executed: int = 0

    def mark_tainted(self, source: str, findings: list[InjectionFinding] | None = None) -> None:
        self.tainted = True
        if source not in self.taint_sources:
            self.taint_sources.append(source)
        if findings:
            self.injection_findings.extend(findings)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()
