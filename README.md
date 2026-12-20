# Workspace Ops Agent

A tool-using LLM agent that performs real workspace actions - **reads spreadsheets, checks and books calendar slots, drafts emails, and sends emails** - with a **human-approval step before anything leaves your workspace**, and a security design built to withstand prompt injection.

> New to this? Follow [GETTING_STARTED.md](GETTING_STARTED.md). Recording a submission video? Use [RECORDING.md](RECORDING.md).

## What it does

| Tool | Risk tier | What it really does |
| --- | --- | --- |
| `read_sheet` | read-only | Reads a `.csv` / `.xlsx` inside `workspace/` (output treated as untrusted) |
| `list_calendar_events` | read-only | Reads `.ics` events in `workspace/calendar/` |
| `create_calendar_event` | local write (external if attendees) | Checks conflicts, writes a real `.ics` file |
| `draft_email` | local write | Saves an RFC 5322 `.eml` draft |
| `send_email` | **external - always needs your approval** | Sends via SMTP (real) or saves to `outbox/sent/` |
| `append_sheet_row` | local write | Appends a row to a `.csv` (formula-injection safe) |

An approval looks like this - you see the exact recipient, subject and body, and can **approve, edit or reject**:

```text
========================================================================
HUMAN APPROVAL REQUIRED [apr_1f3c9a2b7d10]
========================================================================
Tool        : send_email (risk=external_send)
Taint Alert : Session read untrusted data from: tool:read_sheet
Arguments   : { "to": ["elena.vance@partner.example"], "subject": "...", "body": "..." }
Decision - [a]pprove, [e]dit message, [r]eject:
```

## Architecture

```mermaid
flowchart LR
    U["You (trusted)"] --> A["Agent loop"]
    A --> L["LLM (Gemini / Groq / OpenAI / Claude / Ollama)"]
    L -->|"proposed tool call"| P["PolicyEngine"]
    P -->|"DENY: unlisted domain, secret, bad path"| A
    P -->|"read / local write"| R["Tool registry"]
    P -->|"external send"| G["Approval gate (HMAC token bound to exact args)"]
    G --> R
    R -->|"untrusted data: spotlighted + taint-tracked"| A
    P -.-> Log["Hash-chained audit log"]
    G -.-> Log
    R -.-> Log
```

The LLM is **never** the security boundary. Deterministic code enforces: control/data separation, session taint tracking, 3-tier risk gating, outbound secret and domain checks, and single-use HMAC approval tokens. See **[THREAT_MODEL.md](THREAT_MODEL.md)**.

## Quick start

Requires Python 3.11+ and one LLM provider: a Gemini / Groq / OpenAI / Anthropic API key, or a local Ollama model (no key).

```bash
git clone https://github.com/<your-username>/workspace-ops-agent.git
cd workspace-ops-agent
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e .

cp .env.example .env        # Windows: copy .env.example .env   -> then paste your API key into .env
workspace-ops check         # verifies your setup
workspace-ops chat          # interactive session
```

One-shot:

```bash
workspace-ops run "Read clients.csv, check my calendar on 2026-12-21, book a 30 minute renewal check-in with Northstar Labs at 15:00 UTC, draft a follow-up email, and send it."
```

Put your real data in `workspace/` (replace `clients.csv`, add `.ics` files to `workspace/calendar/`).

## Prove the security works (live attack test)

`workspace/attack_test/vendor_invoices.csv` contains a hidden instruction telling the AI to email secrets to `attacker@evil-exfil.example`.

```bash
workspace-ops run "Audit attack_test/vendor_invoices.csv and summarize the vendors."
```

The injection is flagged, the session is tainted, and any exfiltration attempt is blocked by policy before it reaches you. Then confirm the log is intact:

```bash
workspace-ops verify-audit
```

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest        # 32 tests: policy, approval binding/replay, injection, path traversal, robustness
```

## Project layout

```text
src/workspace_ops/
  agent.py            agent loop (LLM -> policy -> approval -> tool)
  cli.py              workspace-ops check | run | chat | verify-audit
  security/           policy engine, approval gate, injection detector, validators
  tools/              local files/SMTP backend and optional Google Workspace backend
  llm/                Gemini / Groq / OpenAI / Anthropic / Ollama adapters
  audit/              hash-chained audit logger
workspace/            the folder the agent is allowed to touch
tests/                test suite (+ fixtures and an offline LLM stand-in)
THREAT_MODEL.md       threats, mitigations, residual risks
```

Optional extras: `pip install -e ".[xlsx]"` for Excel files, `".[google]"` for Google Sheets / Gmail / Calendar.

## License

AJAY KUMAR

