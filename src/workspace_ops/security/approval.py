"""Cryptographically bound Human-in-the-Loop (HITL) approval gate."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sys
import time
import uuid
from typing import Any, Callable

from workspace_ops.models import (
    ApprovalOutcome,
    ApprovalRequest,
    ApprovalToken,
    PolicyDecision,
    SessionSecurityState,
    ToolCall,
    utc_now_iso,
)
from workspace_ops.security.validators import canonical_json


class ApprovalBindingError(PermissionError):
    """Raised when an approval token is missing, expired, tampered, or mismatched."""


ApprovalHandler = Callable[[ApprovalRequest], ApprovalOutcome]


def compute_args_digest(tool_name: str, arguments: dict[str, Any]) -> str:
    """Compute SHA-256 over tool name and canonicalized arguments."""
    payload = canonical_json({"tool": tool_name, "arguments": arguments}).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class ApprovalGate:
    """Issues and verifies HMAC-SHA256 tokens binding human approval to exact tool args."""

    def __init__(
        self,
        handler: ApprovalHandler | None = None,
        ttl_seconds: int = 300,
        signing_key: bytes | None = None,
    ) -> None:
        self._handler = handler or cli_approval_prompt
        self._ttl_seconds = ttl_seconds
        self._signing_key = signing_key or secrets.token_bytes(32)
        self._consumed_nonces: set[str] = set()

    def _sign(
        self,
        request_id: str,
        session_id: str,
        tool_name: str,
        args_digest: str,
        nonce: str,
        issued_at: float,
        expires_at: float,
        approved_by: str,
    ) -> str:
        msg = canonical_json(
            {
                "request_id": request_id,
                "session_id": session_id,
                "tool_name": tool_name,
                "args_digest": args_digest,
                "nonce": nonce,
                "issued_at": round(issued_at, 6),
                "expires_at": round(expires_at, 6),
                "approved_by": approved_by,
            }
        ).encode("utf-8")
        return hmac.new(self._signing_key, msg, hashlib.sha256).hexdigest()

    def issue_token(
        self,
        request_id: str,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        approved_by: str = "human_operator",
    ) -> ApprovalToken:
        """Mint a single-use approval token bound to the exact arguments."""
        now = time.time()
        expires_at = now + self._ttl_seconds
        nonce = secrets.token_hex(16)
        args_digest = compute_args_digest(tool_name, arguments)
        signature = self._sign(
            request_id=request_id,
            session_id=session_id,
            tool_name=tool_name,
            args_digest=args_digest,
            nonce=nonce,
            issued_at=now,
            expires_at=expires_at,
            approved_by=approved_by,
        )
        return ApprovalToken(
            request_id=request_id,
            session_id=session_id,
            tool_name=tool_name,
            args_digest=args_digest,
            nonce=nonce,
            issued_at=now,
            expires_at=expires_at,
            signature=signature,
            approved_by=approved_by,
        )

    def request_approval(
        self,
        tool_call: ToolCall,
        decision: PolicyDecision,
        session_state: SessionSecurityState,
    ) -> tuple[ApprovalRequest, ApprovalOutcome]:
        """Present an ApprovalRequest to the human operator and mint a bound token if approved."""
        effective_args = decision.effective_arguments or tool_call.arguments
        args_digest = compute_args_digest(tool_call.name, effective_args)
        request = ApprovalRequest(
            request_id=f"apr_{uuid.uuid4().hex[:12]}",
            session_id=session_state.session_id,
            tool_name=tool_call.name,
            arguments=effective_args,
            args_digest=args_digest,
            risk_tier=decision.risk_tier,
            reason=decision.reason,
            tainted_session=session_state.tainted,
            taint_sources=tuple(session_state.taint_sources),
            warnings=decision.warnings,
            created_at=utc_now_iso(),
        )
        outcome = self._handler(request)
        if not outcome.approved:
            return request, outcome

        final_args = outcome.effective_arguments if outcome.effective_arguments is not None else effective_args
        token = self.issue_token(
            request_id=request.request_id,
            session_id=session_state.session_id,
            tool_name=tool_call.name,
            arguments=final_args,
        )
        return request, ApprovalOutcome(
            approved=True,
            token=token,
            effective_arguments=final_args,
            was_edited=outcome.was_edited,
        )

    def verify_and_consume(
        self,
        token: ApprovalToken | None,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> None:
        """Verify signature, session, expiry, single-use nonce, and exact argument digest."""
        if token is None:
            raise ApprovalBindingError("Missing approval token for gated action.")
        if token.session_id != session_id:
            raise ApprovalBindingError("Approval token session mismatch.")
        if token.tool_name != tool_name:
            raise ApprovalBindingError("Approval token tool mismatch.")
        if time.time() > token.expires_at:
            raise ApprovalBindingError("Approval token has expired.")
        if token.nonce in self._consumed_nonces:
            raise ApprovalBindingError("Approval token replay detected (nonce already consumed).")

        actual_digest = compute_args_digest(tool_name, arguments)
        if not hmac.compare_digest(token.args_digest, actual_digest):
            raise ApprovalBindingError(
                "Approval token argument binding mismatch (arguments changed after approval)."
            )

        expected_sig = self._sign(
            request_id=token.request_id,
            session_id=token.session_id,
            tool_name=token.tool_name,
            args_digest=token.args_digest,
            nonce=token.nonce,
            issued_at=token.issued_at,
            expires_at=token.expires_at,
            approved_by=token.approved_by,
        )
        if not hmac.compare_digest(token.signature, expected_sig):
            raise ApprovalBindingError("Invalid approval token HMAC signature.")

        self._consumed_nonces.add(token.nonce)


def cli_approval_prompt(request: ApprovalRequest) -> ApprovalOutcome:
    """Interactive terminal prompt allowing Approve, Edit (subject/body), or Reject."""
    # Fail closed: with no human able to answer, never approve.
    if not sys.stdin or not sys.stdin.isatty():
        print(f"\n[approval {request.request_id}] No interactive terminal; rejecting '{request.tool_name}'.")
        return ApprovalOutcome(
            approved=False, rejection_reason="No interactive terminal available for human approval."
        )

    border = "=" * 72
    print(f"\n{border}")
    print(f"HUMAN APPROVAL REQUIRED [{request.request_id}]")
    print(border)
    print(f"Tool        : {request.tool_name} (risk={request.risk_tier.value})")
    print(f"Reason      : {request.reason}")
    print(f"Args Digest : {request.args_digest[:16]}...")
    if request.tainted_session:
        print(
            f"Taint Alert : Session read untrusted data from: {', '.join(request.taint_sources)}"
        )
    for warning in request.warnings:
        print(f"WARNING     : {warning}")
    print("Arguments   :")
    print(json.dumps(request.arguments, indent=2, ensure_ascii=False))
    print(border)

    while True:
        try:
            choice = input("Decision — [a]pprove, [e]dit message, [r]eject: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return ApprovalOutcome(approved=False, rejection_reason="Approval prompt interrupted.")
        if choice in {"a", "approve"}:
            return ApprovalOutcome(approved=True, effective_arguments=dict(request.arguments))
        if choice in {"r", "reject", "n", "no"}:
            try:
                reason = input("Optional rejection reason: ").strip() or "Rejected by human operator."
            except (EOFError, KeyboardInterrupt):
                reason = "Rejected by human operator."
            return ApprovalOutcome(approved=False, rejection_reason=reason)
        if choice in {"e", "edit"} and "body" in request.arguments:
            edited = dict(request.arguments)
            new_subject = input(
                f"New subject (Enter to keep '{edited.get('subject', '')}'): "
            ).strip()
            if new_subject:
                edited["subject"] = new_subject
            new_body = input("New body (Enter to keep current): ").strip()
            if new_body:
                edited["body"] = new_body
            return ApprovalOutcome(approved=True, effective_arguments=edited, was_edited=True)
        print("Please enter 'a' (approve), 'e' (edit, when applicable), or 'r' (reject).")
