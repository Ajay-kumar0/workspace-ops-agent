"""Input, path, email, secret-leak, and formula-injection validators."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


class ValidationError(ValueError):
    """Raised when tool arguments fail schema or safety validation."""


class PathSecurityError(ValidationError):
    """Raised when a path attempts to escape the workspace root or access sensitive files."""


class SecretLeakError(ValidationError):
    """Raised when outbound content appears to contain credentials or private keys."""


_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")

_SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "credentials.json",
    "token.json",
    "id_rsa",
    "id_ed25519",
    "audit_log.jsonl",
}

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("Generic secret assignment", re.compile(r"(?i)\b(?:password|api_key|secret_key|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}")),
)


def canonical_json(data: Any) -> str:
    """Deterministic JSON serialization used for cryptographic digest binding."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_workspace_path(workspace_root: Path, relative_or_subpath: str) -> Path:
    """Resolve path and verify it stays strictly within workspace_root and avoids secret files."""
    if not relative_or_subpath or not isinstance(relative_or_subpath, str):
        raise PathSecurityError("Path must be a non-empty string.")
    if "\x00" in relative_or_subpath:
        raise PathSecurityError("Null byte detected in path.")

    root_resolved = workspace_root.resolve()
    candidate_input = Path(relative_or_subpath)
    if candidate_input.is_absolute():
        candidate = candidate_input.resolve(strict=False)
    else:
        candidate = (root_resolved / candidate_input).resolve(strict=False)

    if not candidate.is_relative_to(root_resolved):
        raise PathSecurityError(
            f"Path traversal blocked: '{relative_or_subpath}' resolves outside workspace root."
        )

    lowered_parts = {part.lower() for part in candidate.parts}
    if candidate.name.lower() in _SENSITIVE_FILENAMES or ".git" in lowered_parts:
        raise PathSecurityError(f"Access to sensitive file '{candidate.name}' is forbidden.")

    return candidate


def validate_no_header_injection(value: str, field_name: str) -> str:
    """Prevent CRLF / null-byte injection in email headers and calendar summaries."""
    if not isinstance(value, str):
        raise ValidationError(f"Field '{field_name}' must be a string.")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValidationError(f"Header injection characters (CR/LF/NUL) rejected in '{field_name}'.")
    return value.strip()


def validate_email_address(address: str) -> str:
    """Validate and normalize a single email address."""
    cleaned = validate_no_header_injection(address, "email").lower()
    if not _EMAIL_RE.match(cleaned):
        raise ValidationError(f"Invalid email address: '{address}'.")
    return cleaned


def extract_email_domain(address: str) -> str:
    """Extract lowercase domain part from a validated email address."""
    return address.rsplit("@", 1)[1].lower()


def scan_for_secrets(text: str) -> list[str]:
    """Return descriptions of any credential/secret patterns found in outbound text."""
    hits: list[str] = []
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


def assert_no_secrets(payload: Any) -> None:
    """Raise SecretLeakError if outbound payload contains secret/key material."""
    serialized = payload if isinstance(payload, str) else canonical_json(payload)
    hits = scan_for_secrets(serialized)
    if hits:
        raise SecretLeakError(
            f"Outbound action blocked: detected potential secret/credential material ({', '.join(hits)})."
        )


def neutralize_csv_formula(cell: str) -> str:
    """Neutralize spreadsheet formula injection (CSV/Excel DDE) by prefixing apostrophe."""
    if cell and cell[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + cell
    return cell
