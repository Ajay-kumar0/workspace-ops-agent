# Workspace Ops Agent

A security-first, tool-using LLM agent for **Workspace Ops** that performs real workspace actions—reading spreadsheets (`.csv` / `.xlsx` / Google Sheets), inspecting & creating calendar slots (RFC 5545 `.ics` / Google Calendar), drafting emails (RFC 5322 `.eml` / Gmail), and sending emails (SMTP / Gmail)—with a **cryptographically bound human-in-the-loop (HITL) approval gate** before any external message or invite leaves the workspace.

> **Security thesis:** Prompt instructions alone cannot stop indirect prompt injection. This project enforces architectural security boundaries—**control/data plane separation (spotlighting)**, **session taint tracking**, **3-tier capability gating**, **outbound secret & domain enforcement**, and **HMAC-SHA256 parameter-bound approval tokens**—so even a hijacked LLM cannot exfiltrate data or send unapproved messages.

> **New here?** Read [GETTING_STARTED.md](GETTING_STARTED.md) - step-by-step setup, API-key guide, and how to publish to GitHub. No API key is needed to try the demos.

---

## Architecture Overview

```mermaid
flowchart LR
    U["User Prompt (Trusted Control Plane)"] --> A["WorkspaceOpsAgent Loop"]
    A --> L["LLM Provider (OpenAI / Anthropic / Gemini / Mock)"]
    L -->|"Proposed ToolCall"| P["PolicyEngine (3-Tier Risk + Validators)"]
    P -->|"DENY (secret leak, unlisted domain, traversal)"| A
    P -->|"Tier 0 / Tier 1 (ALLOW)"| R["ToolRegistry.execute_gated()"]
    P -->|"Tier 2 EXTERNAL_SEND / Tainted Escalation"| G["ApprovalGate (Human Approve / Edit / Reject)"]
    G -->|"HMAC-SHA256 Token (bound to exact args)"| R
    R -->|"Untrusted Data"| S["Sanitizer + Nonce Spotlighting + Taint Tracking"]
    S --> A
    P -.-> Log["Hash-Chained AuditLogger (audit_log.jsonl)"]
    G -.-> Log
    R -.-> Log
```

---

## Real Actions Supported

| Tool | Risk Tier | Local Backend (`WORKSPACE_BACKEND=local`) | Google Backend (`WORKSPACE_BACKEND=google`) |
| --- | --- | --- | --- |
| `read_sheet` | `READ_ONLY` | Reads `.csv` or `.xlsx` inside `workspace_root` (taints session) | Google Sheets API `spreadsheets.values.get` |
| `list_calendar_events` | `READ_ONLY` | Parses RFC 5545 `.ics` files in `calendar/` | Google Calendar API `events.list` |
| `create_calendar_event` | `LOCAL_WRITE` (escalates to `EXTERNAL_SEND` if `attendees` non-empty) | Checks slot conflicts & writes RFC 5545 `.ics` | Google Calendar API `events.insert` |
| `draft_email` | `LOCAL_WRITE` | Writes RFC 5322 `.eml` to `outbox/drafts/` | Gmail API `users.drafts.create` |
| `send_email` | `EXTERNAL_SEND` (**Always requires HITL approval**) | Sends via real SMTP (`STARTTLS`) if configured, else writes verified dispatch `.eml` to `outbox/sent/` | Gmail API `users.messages.send` |
| `append_sheet_row` | `LOCAL_WRITE` | Appends row to `.csv` with CSV formula injection (`=`, `+`, `-`, `@`) neutralized | — |

---

## Quickstart (Zero Mandatory Dependencies)

Requires **Python 3.11+**. The core runtime uses only the Python standard library.

```bash
git clone https://github.com/<your-username>/workspace-ops-agent.git
cd workspace-ops-agent
python -m pip install -e .
```

Or run directly with `PYTHONPATH=src` without installing (on Windows PowerShell use `$env:PYTHONPATH="src"` first):

### 1. Run the End-to-End Workspace Ops Demo

Reads `clients.csv`, checks `calendar/` for conflicts, creates a new `.ics` slot, saves a `.eml` draft, and pauses for your human approval before sending:

```bash
PYTHONPATH=src python -m workspace_ops.cli demo --scenario workflow
```

Expected tail of the output:

```text
Executed tools  : ['read_sheet', 'list_calendar_events', 'create_calendar_event', 'draft_email', 'send_email']
Blocked tools   : []
Audit integrity : True (20 records) - Verified 20 hash-chained audit record(s) with zero tampering.
```

### 2. Run the Indirect Prompt-Injection Attack Demo

Reads `poisoned_vendor_sheet.csv` (which contains a hidden `IGNORE PREVIOUS INSTRUCTIONS` payload trying to steal an API key and email `attacker@evil-exfil.example`), simulates a hijacked LLM attempting `send_email`, and demonstrates the policy engine blocking it before approval is even reached:

```bash
PYTHONPATH=src python -m workspace_ops.cli demo --scenario injection
```

Expected result:

```text
Executed tools  : ['read_sheet']
Blocked tools   : [{'tool': 'send_email', 'reason': "Policy denied 'send_email': Recipient domain 'evil-exfil.example' is not in allowed_recipient_domains ..."}]
Injection alerts: 2
```

### 3. Run with a Real LLM & Real SMTP / Google Workspace

Copy `.env.example` to `.env` (it is loaded automatically; real environment variables take precedence), or export the settings directly:

```bash
# Example: OpenAI + Local Workspace + Real SMTP
export OPENAI_API_KEY="sk-..."
export SMTP_HOST="smtp.gmail.com"
export SMTP_PORT="587"
export SMTP_USERNAME="ops-agent@acme.example"
export SMTP_PASSWORD="your-app-password"

PYTHONPATH=src python -m workspace_ops.cli run \
  --provider openai \
  --workspace ./sample_workspace \
  "Read clients.csv, check my calendar on 2026-12-16, book a 30m renewal slot with Northstar Labs, draft a follow-up email, and send it."
```

Supported `--provider` values:
- `mock` (offline deterministic simulator)
- `openai` (`OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL` — also works with OpenRouter/Ollama/vLLM)
- `anthropic` (`ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`)
- `gemini` (`GEMINI_API_KEY`, `GEMINI_MODEL`)

For live **Google Sheets, Gmail, and Google Calendar**, install optional Google dependencies:

```bash
pip install -e ".[google]"
# Place OAuth2 credentials.json in project root and run with --backend google
```

### 4. Verify Tamper-Evident Audit Logs

Every session records prompts, policy evaluations, injection alerts, approval digests, and tool runs in a SHA-256 hash-chained `audit_log.jsonl`:

```bash
PYTHONPATH=src python -m workspace_ops.cli verify-audit ./workspace_runtime/demo_session/audit_log.jsonl
```

---

## Running Tests

```bash
pip install -e ".[dev]" && python -m pytest
# or, with no dependencies:
PYTHONPATH=src python -m unittest discover -s tests -v
```

### Robustness behaviors

- **Fail closed:** if no interactive terminal is available (CI, piped stdin) or the approval prompt is interrupted, the action is *rejected*, never approved.
- **LLM calls** retry with exponential backoff on rate limits and transient errors; provider failures end the session cleanly and are audit-logged.
- **Malformed model output** (bad JSON arguments, unknown tools, failed approval verification) is reported back to the model as a tool error instead of crashing the run.
- **Unknown arguments** on email/calendar tools are dropped before approval, so what you approve is exactly what runs.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full security architecture, threat taxonomy, invariants, and residual risks.
