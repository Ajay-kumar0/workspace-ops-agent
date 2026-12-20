"""Command-line interface for Workspace Ops Agent."""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import replace
from pathlib import Path

from workspace_ops.agent import AgentRunResult, WorkspaceOpsAgent
from workspace_ops.audit.logger import verify_audit_log
from workspace_ops.config import PROVIDER_KEY_VARS, AgentConfig
from workspace_ops.llm.providers import create_provider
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


def _load_config(args: argparse.Namespace) -> AgentConfig:
    config = AgentConfig.from_env(workspace_root=args.workspace)
    return replace(
        config,
        provider=args.provider or config.provider,
        model=args.model or config.model,
        backend=args.backend or config.backend,
    )


def _build_agent(config: AgentConfig) -> WorkspaceOpsAgent:
    provider = create_provider(config.provider, config.model)
    registry = _build_registry(config)
    gate = ApprovalGate(handler=cli_approval_prompt, ttl_seconds=config.policy.approval_ttl_seconds)
    return WorkspaceOpsAgent(config=config, provider=provider, registry=registry, approval_gate=gate)


def _print_result(result: AgentRunResult) -> None:
    print("\n--- AGENT RESPONSE ---")
    print(result.final_response)
    print("\n--- SECURITY SUMMARY ---")
    print(f"Session ID      : {result.session_id}")
    print(f"Executed tools  : {', '.join(result.executed_tools) or 'none'}")
    print(f"Blocked tools   : {result.blocked_tools or 'none'}")
    print(f"Tainted session : {result.tainted_session} ({', '.join(result.taint_sources) or 'no untrusted data read'})")
    print(f"Injection alerts: {result.injection_alerts}")
    print(f"Audit log       : {result.audit_log_path}")


def cmd_run(args: argparse.Namespace) -> int:
    try:
        agent = _build_agent(_load_config(args))
    except (ValueError, ImportError, RuntimeError) as exc:
        print(f"Configuration error: {exc}\nRun 'workspace-ops check' for help.", file=sys.stderr)
        return 2
    _print_result(agent.run(args.prompt))
    return 0


def cmd_chat(args: argparse.Namespace) -> int:
    try:
        agent = _build_agent(_load_config(args))
    except (ValueError, ImportError, RuntimeError) as exc:
        print(f"Configuration error: {exc}\nRun 'workspace-ops check' for help.", file=sys.stderr)
        return 2
    cfg = agent.config
    print(f"Workspace Ops Agent | provider={cfg.provider} | workspace={cfg.workspace_root}")
    print("Type a request, or 'exit' to quit. Anything external needs your approval.\n")
    while True:
        try:
            prompt = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if prompt.lower() in {"exit", "quit", "q"}:
            return 0
        if prompt:
            _print_result(agent.run(prompt))
            print()


def cmd_check(args: argparse.Namespace) -> int:
    config = _load_config(args)
    ok = True

    def line(good: bool, label: str, detail: str) -> None:
        nonlocal ok
        ok = ok and good
        print(f"[{'OK' if good else '!!'}] {label:<16} {detail}")

    line(sys.version_info >= (3, 11), "Python", sys.version.split()[0] + " (need 3.11+)")
    line(Path(".env").is_file(), ".env file", "found" if Path(".env").is_file() else "missing - copy .env.example to .env")
    var = PROVIDER_KEY_VARS.get(config.provider)
    key = os.getenv(var or "", "")
    if var == "":
        key = "local"
        line(True, f"{config.provider}", "local model - no API key needed")
    else:
        line(bool(key), f"{config.provider} key", f"{var} is set ({key[:4]}..., {len(key)} chars)" if key else f"{var} is NOT set")
    if args.live and key:
        try:
            print("     testing your key with one small API call (up to ~30s)...", flush=True)
            prov = create_provider(config.provider, config.model)
            if hasattr(prov, "_ensure_model"):
                prov._ensure_model()
                if prov._candidates:
                    print(f"     models available to you (tried in order): {', '.join(prov._candidates[:4])}", flush=True)
            prov.chat("Reply with OK.", [{"role": "user", "content": "ping"}], [])
            line(True, "Live API test", f"key accepted, model = {getattr(prov, 'model', '?')}")
        except Exception as exc:  # noqa: BLE001
            line(False, "Live API test", str(exc).replace("\n", " ")[:400])
    ws = config.workspace_root
    line(ws.is_dir(), "Workspace", str(ws))
    if ws.is_dir():
        files = sorted(p.name for p in ws.iterdir() if p.is_file() and p.suffix in {".csv", ".xlsx"})
        line(bool(files), "Sheets", ", ".join(files) or "no .csv/.xlsx files - put your data here")
    domains = ", ".join(config.policy.allowed_recipient_domains)
    line(True, "Allowed domains", domains + "  (edit ALLOWED_RECIPIENT_DOMAINS in .env)")
    line(True, "Email sending", "REAL via SMTP " + config.smtp.host if config.smtp.enabled else "saved to workspace/outbox/sent/ (set SMTP_* for real delivery)")
    print("\nReady." if ok else "\nFix the [!!] items above, then run again.")
    return 0 if ok else 1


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

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--workspace", default=None, help="Workspace folder (default: ./workspace).")
        p.add_argument("--provider", choices=sorted(PROVIDER_KEY_VARS), default=None)
        p.add_argument("--model", default="", help="Override model name.")
        p.add_argument("--backend", choices=["local", "google"], default=None)

    run_p = sub.add_parser("run", help="Run one task; you approve anything external.")
    run_p.add_argument("prompt", help="What you want the agent to do.")
    common(run_p)
    run_p.set_defaults(func=cmd_run)

    chat_p = sub.add_parser("chat", help="Interactive session (several requests in a row).")
    common(chat_p)
    chat_p.set_defaults(func=cmd_chat)

    check_p = sub.add_parser("check", help="Check that your setup is ready.")
    check_p.add_argument("--live", action="store_true", help="Also make one tiny real API call to test the key.")
    common(check_p)
    check_p.set_defaults(func=cmd_check)

    audit_p = sub.add_parser("verify-audit", help="Verify hash-chained audit log integrity.")
    audit_p.add_argument("log_path", nargs="?", default="./workspace/audit_log.jsonl")
    audit_p.set_defaults(func=cmd_verify_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    _load_dotenv()
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
