"""Configuration and security policy settings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv_list(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip().lower() for item in value.split(",") if item.strip())


# provider -> env var holding its API key ("" = no key needed, e.g. local Ollama)
PROVIDER_KEY_VARS = {
    "gemini": "GEMINI_API_KEY",
    "groq": "GROQ_API_KEY",
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "ollama": "",
}


def _detect_provider() -> str:
    """Use LLM_PROVIDER if set, otherwise the first provider that has an API key configured."""
    explicit = os.getenv("LLM_PROVIDER", "").strip().lower()
    if explicit:
        return explicit
    for name, var in PROVIDER_KEY_VARS.items():
        if var and os.getenv(var):
            return name
    return "gemini"


@dataclass(frozen=True)
class SecurityPolicyConfig:
    """Explicit security guardrails enforced by the PolicyEngine."""

    allowed_recipient_domains: tuple[str, ...] = ("acme.example", "partner.example")
    block_unlisted_domains: bool = True
    max_recipients_per_email: int = 5
    max_actions_per_session: int = 12
    max_external_sends_per_session: int = 3
    require_approval_for_local_writes: bool = False
    require_approval_for_local_calendar: bool = False
    approval_ttl_seconds: int = 300
    max_sheet_rows: int = 200


@dataclass(frozen=True)
class SMTPConfig:
    """Optional real SMTP configuration for send_email."""

    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    sender: str = "ops-agent@acme.example"
    use_tls: bool = True

    @property
    def enabled(self) -> bool:
        return bool(self.host.strip())


@dataclass(frozen=True)
class AgentConfig:
    """Top-level configuration for WorkspaceOpsAgent."""

    workspace_root: Path = field(default_factory=lambda: Path("./workspace").resolve())
    audit_log_path: Path = field(default_factory=lambda: Path("./audit_log.jsonl").resolve())
    provider: str = "gemini"
    model: str = ""
    backend: str = "local"
    max_steps: int = 10
    policy: SecurityPolicyConfig = field(default_factory=SecurityPolicyConfig)
    smtp: SMTPConfig = field(default_factory=SMTPConfig)

    @classmethod
    def from_env(cls, workspace_root: str | Path | None = None) -> AgentConfig:
        """Load configuration from environment variables with safe defaults."""
        root = Path(workspace_root or os.getenv("WORKSPACE_ROOT", "./workspace")).resolve()
        audit_path = Path(os.getenv("AUDIT_LOG_PATH", str(root / "audit_log.jsonl"))).resolve()
        domains = _parse_csv_list(os.getenv("ALLOWED_RECIPIENT_DOMAINS"))
        policy = SecurityPolicyConfig(
            allowed_recipient_domains=domains or ("acme.example", "partner.example"),
            block_unlisted_domains=_parse_bool(os.getenv("BLOCK_UNLISTED_DOMAINS"), True),
            max_recipients_per_email=int(os.getenv("MAX_RECIPIENTS_PER_EMAIL", "5")),
            max_actions_per_session=int(os.getenv("MAX_ACTIONS_PER_SESSION", "12")),
            max_external_sends_per_session=int(os.getenv("MAX_EXTERNAL_SENDS_PER_SESSION", "3")),
            require_approval_for_local_writes=_parse_bool(
                os.getenv("REQUIRE_APPROVAL_FOR_LOCAL_WRITES"), False
            ),
            require_approval_for_local_calendar=_parse_bool(
                os.getenv("REQUIRE_APPROVAL_FOR_LOCAL_CALENDAR"), False
            ),
        )
        smtp = SMTPConfig(
            host=os.getenv("SMTP_HOST", ""),
            port=int(os.getenv("SMTP_PORT", "587")),
            username=os.getenv("SMTP_USERNAME", ""),
            password=os.getenv("SMTP_PASSWORD", ""),
            sender=os.getenv("SMTP_FROM", "ops-agent@acme.example"),
            use_tls=_parse_bool(os.getenv("SMTP_USE_TLS"), True),
        )
        return cls(
            workspace_root=root,
            audit_log_path=audit_path,
            provider=_detect_provider(),
            model=os.getenv("LLM_MODEL", ""),
            backend=os.getenv("WORKSPACE_BACKEND", "local").lower(),
            max_steps=int(os.getenv("MAX_AGENT_STEPS", "10")),
            policy=policy,
            smtp=smtp,
        )
