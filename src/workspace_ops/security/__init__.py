"""Security controls for prompt injection defense, validation, policy, and approval."""

from workspace_ops.security.approval import ApprovalBindingError, ApprovalGate, cli_approval_prompt
from workspace_ops.security.injection_detector import (
    scan_for_prompt_injection,
    spotlight_untrusted_text,
    strip_dangerous_unicode,
)
from workspace_ops.security.policy import PolicyEngine
from workspace_ops.security.validators import (
    PathSecurityError,
    SecretLeakError,
    ValidationError,
    canonical_json,
    neutralize_csv_formula,
    scan_for_secrets,
    validate_email_address,
    validate_no_header_injection,
    validate_workspace_path,
)

__all__ = [
    "ApprovalBindingError",
    "ApprovalGate",
    "PathSecurityError",
    "PolicyEngine",
    "SecretLeakError",
    "ValidationError",
    "canonical_json",
    "cli_approval_prompt",
    "neutralize_csv_formula",
    "scan_for_prompt_injection",
    "scan_for_secrets",
    "spotlight_untrusted_text",
    "strip_dangerous_unicode",
    "validate_email_address",
    "validate_no_header_injection",
    "validate_workspace_path",
]
