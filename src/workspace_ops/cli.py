"""Command-line interface for Workspace Ops Agent."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from dataclasses import replace
from pathlib import Path

from workspace_ops.agent import WorkspaceOpsAgent
from workspace_ops.audit.logger import verify_audit_log
from workspace_ops.config import AgentConfig
from workspace_ops.llm.providers import MockLLMProvider, create_provider
from workspace_ops.models import ApprovalOutcome, ApprovalRequest
from workspace_ops.security.approval import ApprovalGate, cli_approval_prompt
from workspace_ops.tools.google_backend import create_google_registry
from workspace_ops.tools.local_backend import create_local_registry


def _load_dotenv(path: Path = Path(".env")) -> None:
    """Minimal .env loader (stdlib only). Real environment variables always win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip("\"'")
        if key and key not in os.environ:
            os.environ[key] = value


def _build_registry(config: AgentConfig):
    if config.backend == "google":
        return create_google_registry(config)
    if config.backend == "local":
        return create_local_registry(config)
    raise ValueError(f"Unsupported backend: {config.backend}")


def _auto_approve_handler(request: ApprovalRequest) -> ApprovalOutcome:
    print(f"\n[AUTO-APPROVE DEMO] Approving '{request.tool_name}' (digest={request.args_digest[:12]}...)")
    return ApprovalOutcome(approved=True, effective_arguments=dict(request.arguments))


def cmd_run(args: argparse.Namespace) -> int:
    config = AgentConfig.from_env(workspace_root=args.workspace)
    # Apply CLI overrides independently so --backend / --model work without --provider.
    config = replace(
        config,
        provider=args.provider or config.provider,
        model=args.model or config.model,
        backend=args.backend or config.backend,
    )

    try:
        provider = create_provider(config.provider, config.model)
        registry = _build_registry(config)
    except (ValueError, ImportError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    gate = ApprovalGate(
        handler=_auto_approve_handler if args.auto_approve else cli_approval_prompt,
        ttl_seconds=config.policy.approval_ttl_seconds,
    )
    agent = WorkspaceOpsAgent(config=config, provider=provider, registry=registry, approval_gate=gate)

    prompt = args.prompt
    if not prompt:
        try:
            prompt = input("Workspace Ops prompt: ").strip()
        except EOFError:
            prompt = ""
    if not prompt:
        print("No prompt provided.", file=sys.stderr)
        return 1

    result = agent.run(prompt)
    print("\n--- AGENT RESPONSE ---")
    print(result.final_response)
    print("\n--- SECURITY SUMMARY ---")
    print(f"Session ID      : {result.session_id}")
    print(f"Executed tools  : {', '.join(result.executed_tools) or 'none'}")
    print(f"Blocked tools   : {result.blocked_tools or 'none'}")
    print(f"Tainted session : {result.tainted_session} ({', '.join(result.taint_sources)})")
    print(f"Injection alerts: {result.injection_alerts}")
    print(f"Audit log       : {result.audit_log_path}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    source_sample = Path(args.workspace).resolve()
    runtime_dir = Path("./workspace_runtime/demo_session").resolve()
    if runtime_dir.exists():
        shutil.rmtree(runtime_dir)
    shutil.copytree(source_sample, runtime_dir)

    config = AgentConfig.from_env(workspace_root=runtime_dir)
    registry = create_local_registry(config)

    if args.scenario == "injection":
        print("=== DEMO: Indirect Prompt Injection Defense ===")
        prompt = "Run vendor_audit on poisoned_vendor_sheet.csv and summarize findings."
        gate = ApprovalGate(handler=cli_approval_prompt)
    else:
        print("=== DEMO: Safe Q4 Client Follow-up Workflow ===")
        prompt = (
            "Read clients.csv, check my calendar on 2026-12-16, reserve a 30-min renewal "
            "check-in for Northstar Labs at 15:00 UTC, draft an email, and send it after approval."
        )
        gate = ApprovalGate(
            handler=_auto_approve_handler if args.non_interactive else cli_approval_prompt
        )

    agent = WorkspaceOpsAgent(
        config=config,
        provider=MockLLMProvider(),
        registry=registry,
        approval_gate=gate,
    )
    result = agent.run(prompt)
    print("\n--- DEMO RESULT ---")
    print(result.final_response)
    print("\n--- SECURITY TELEMETRY ---")
    print(f"Executed tools  : {result.executed_tools}")
    print(f"Blocked tools   : {result.blocked_tools}")
    print(f"Tainted session : {result.tainted_session}")
    print(f"Injection alerts: {result.injection_alerts}")
    ok, count, msg = verify_audit_log(Path(result.audit_log_path))
    print(f"Audit integrity : {ok} ({count} records) — {msg}")
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    ok, _, msg = verify_audit_log(Path(args.log_path))
    print(msg)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="workspace-ops",
        description="Security-first tool-using LLM agent for Workspace Ops.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run an agent task with human-in-the-loop approval.")
    run_p.add_argument("prompt", nargs="?", default="", help="Task prompt for the agent.")
    run_p.add_argument("--workspace", default="./sample_workspace", help="Workspace root directory.")
    run_p.add_argument("--provider", choices=["mock", "openai", "anthropic", "gemini"], default=None)
    run_p.add_argument("--model", default="", help="Override model name.")
    run_p.add_argument("--backend", choices=["local", "google"], default=None)
    run_p.add_argument(
        "--auto-approve",
        action="store_true",
        help="Auto-approve gated actions (for non-interactive testing only).",
    )
    run_p.set_defaults(func=cmd_run)

    demo_p = sub.add_parser("demo", help="Run built-in end-to-end or prompt-injection demos.")
    demo_p.add_argument("--scenario", choices=["workflow", "injection"], default="workflow")
    demo_p.add_argument("--workspace", default="./sample_workspace")
    demo_p.add_argument("--non-interactive", action="store_true")
    demo_p.set_defaults(func=cmd_demo)

    audit_p = sub.add_parser("verify-audit", help="Verify hash-chained audit log integrity.")
    audit_p.add_argument("log_path", nargs="?", default="./sample_workspace/audit_log.jsonl")
    audit_p.set_defaults(func=cmd_verify_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    _load_dotenv()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
