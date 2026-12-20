"""Policy engine implementing 3-tier risk classification and taint-aware guardrails."""

from __future__ import annotations

from typing import Any

from workspace_ops.config import SecurityPolicyConfig
from workspace_ops.models import (
    PolicyAction,
    PolicyDecision,
    RiskTier,
    SessionSecurityState,
    ToolCall,
)
from workspace_ops.security.validators import (
    ValidationError,
    assert_no_secrets,
    extract_email_domain,
    validate_email_address,
    validate_no_header_injection,
)


_EMAIL_FIELDS = frozenset({"to", "cc", "subject", "body", "draft_id"})
_CALENDAR_FIELDS = frozenset({"title", "start_time", "end_time", "description", "attendees"})


class PolicyEngine:
    """Evaluates proposed tool calls before execution."""

    def __init__(self, config: SecurityPolicyConfig) -> None:
        self._config = config

    def evaluate(
        self,
        tool_call: ToolCall,
        base_risk_tier: RiskTier,
        session_state: SessionSecurityState,
    ) -> PolicyDecision:
        """Evaluate tool call arguments, budgets, taint state, and domain policies."""
        if session_state.actions_executed >= self._config.max_actions_per_session:
            return PolicyDecision(
                action=PolicyAction.DENY,
                risk_tier=base_risk_tier,
                reason=(
                    f"Session action budget exceeded ({session_state.actions_executed}/"
                    f"{self._config.max_actions_per_session})."
                ),
            )

        args = dict(tool_call.arguments)
        warnings: list[str] = []
        effective_tier = base_risk_tier

        try:
            if tool_call.name in {"draft_email", "send_email"}:
                args, email_warnings = self._validate_email_args(args)
                warnings.extend(email_warnings)
            elif tool_call.name == "create_calendar_event":
                args, cal_warnings, has_external_attendees = self._validate_calendar_args(args)
                warnings.extend(cal_warnings)
                if has_external_attendees:
                    effective_tier = RiskTier.EXTERNAL_SEND
            elif tool_call.name == "append_sheet_row":
                assert_no_secrets(args)
        except ValidationError as exc:
            return PolicyDecision(
                action=PolicyAction.DENY,
                risk_tier=effective_tier,
                reason=str(exc),
            )

        if session_state.tainted and session_state.injection_findings:
            high_count = sum(1 for f in session_state.injection_findings if f.severity == "high")
            if high_count > 0:
                warnings.append(
                    f"Session flagged {high_count} high-severity prompt-injection pattern(s) in prior workspace data."
                )

        if effective_tier == RiskTier.READ_ONLY:
            return PolicyDecision(
                action=PolicyAction.ALLOW,
                risk_tier=effective_tier,
                reason="Read-only workspace inspection within sandboxed scope.",
                warnings=tuple(warnings),
                effective_arguments=args,
            )

        if effective_tier == RiskTier.LOCAL_WRITE:
            requires_approval = self._config.require_approval_for_local_writes or (
                tool_call.name == "create_calendar_event"
                and self._config.require_approval_for_local_calendar
            )
            # Tainted sessions with high-severity injection findings escalate local writes too!
            if session_state.tainted and any(
                f.severity == "high" for f in session_state.injection_findings
            ):
                requires_approval = True
                warnings.append(
                    "Escalated to human approval because session contains high-severity injection alerts."
                )

            return PolicyDecision(
                action=PolicyAction.REQUIRE_APPROVAL if requires_approval else PolicyAction.ALLOW,
                risk_tier=effective_tier,
                reason=(
                    "Local reversible write escalated for human review."
                    if requires_approval
                    else "Local reversible write within workspace sandbox."
                ),
                warnings=tuple(warnings),
                effective_arguments=args,
            )

        # Tier 2: EXTERNAL_SEND — ALWAYS requires human approval.
        if session_state.external_sends_executed >= self._config.max_external_sends_per_session:
            return PolicyDecision(
                action=PolicyAction.DENY,
                risk_tier=effective_tier,
                reason=(
                    f"External send budget exceeded ({session_state.external_sends_executed}/"
                    f"{self._config.max_external_sends_per_session})."
                ),
            )

        return PolicyDecision(
            action=PolicyAction.REQUIRE_APPROVAL,
            risk_tier=RiskTier.EXTERNAL_SEND,
            reason=f"Action '{tool_call.name}' has external side effects and requires explicit human approval.",
            warnings=tuple(warnings),
            effective_arguments=args,
        )

    def _validate_email_args(self, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        warnings: list[str] = []
        raw_to = args.get("to")
        if isinstance(raw_to, str):
            recipients = [raw_to]
        elif isinstance(raw_to, list) and raw_to:
            recipients = [str(r) for r in raw_to]
        else:
            raise ValidationError("Field 'to' must be a non-empty email address or list of addresses.")

        raw_cc = args.get("cc") or []
        if isinstance(raw_cc, str):
            raw_cc = [raw_cc]
        if not isinstance(raw_cc, list):
            raise ValidationError("Field 'cc' must be a list of email addresses.")
        cc_list = [str(r) for r in raw_cc]
        all_recipients = recipients + cc_list
        if len(all_recipients) > self._config.max_recipients_per_email:
            raise ValidationError(
                f"Too many recipients ({len(all_recipients)} > max {self._config.max_recipients_per_email})."
            )

        normalized_to = [validate_email_address(r) for r in recipients]
        normalized_cc = [validate_email_address(r) for r in cc_list]

        for addr in normalized_to + normalized_cc:
            domain = extract_email_domain(addr)
            if (
                self._config.allowed_recipient_domains
                and domain not in self._config.allowed_recipient_domains
            ):
                if self._config.block_unlisted_domains:
                    raise ValidationError(
                        f"Recipient domain '{domain}' is not in allowed_recipient_domains "
                        f"({', '.join(self._config.allowed_recipient_domains)})."
                    )
                warnings.append(f"Recipient '{addr}' is outside preferred domains.")

        subject = validate_no_header_injection(str(args.get("subject", "")), "subject")
        if not subject:
            raise ValidationError("Email subject cannot be empty.")

        body = str(args.get("body", "")).strip()
        if not body:
            raise ValidationError("Email body cannot be empty.")

        # Block any secret/API-key material from entering drafts or outbound emails.
        assert_no_secrets({"subject": subject, "body": body})

        # Only forward known fields: anything else (e.g. a smuggled 'bcc') is dropped, not executed.
        dropped = sorted(set(args) - _EMAIL_FIELDS)
        if dropped:
            warnings.append(f"Ignored unsupported argument(s): {', '.join(dropped)}")
        updated = {k: v for k, v in args.items() if k in _EMAIL_FIELDS}
        updated["to"] = normalized_to
        if normalized_cc:
            updated["cc"] = normalized_cc
        updated["subject"] = subject
        updated["body"] = body
        return updated, warnings

    def _validate_calendar_args(
        self, args: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str], bool]:
        warnings: list[str] = []
        title = validate_no_header_injection(str(args.get("title", "")), "title")
        if not title:
            raise ValidationError("Calendar event 'title' cannot be empty.")

        start_time = validate_no_header_injection(str(args.get("start_time", "")), "start_time")
        end_time = validate_no_header_injection(str(args.get("end_time", "")), "end_time")
        if not start_time or not end_time:
            raise ValidationError("Calendar event requires both 'start_time' and 'end_time'.")

        raw_attendees = args.get("attendees") or []
        if not isinstance(raw_attendees, list):
            raise ValidationError("Calendar 'attendees' must be a list of email addresses.")

        normalized_attendees = [validate_email_address(str(a)) for a in raw_attendees]
        for addr in normalized_attendees:
            domain = extract_email_domain(addr)
            if (
                self._config.allowed_recipient_domains
                and domain not in self._config.allowed_recipient_domains
                and self._config.block_unlisted_domains
            ):
                raise ValidationError(
                    f"Attendee domain '{domain}' is not in allowed_recipient_domains."
                )

        description = str(args.get("description", "")).strip()
        assert_no_secrets({"title": title, "description": description})

        has_external_attendees = len(normalized_attendees) > 0
        if has_external_attendees:
            warnings.append(
                f"Calendar invite will notify {len(normalized_attendees)} attendee(s): "
                f"{', '.join(normalized_attendees)}"
            )

        dropped = sorted(set(args) - _CALENDAR_FIELDS)
        if dropped:
            warnings.append(f"Ignored unsupported argument(s): {', '.join(dropped)}")
        updated = {k: v for k, v in args.items() if k in _CALENDAR_FIELDS}
        updated["title"] = title
        updated["start_time"] = start_time
        updated["end_time"] = end_time
        updated["attendees"] = normalized_attendees
        updated["description"] = description
        return updated, warnings, has_external_attendees
