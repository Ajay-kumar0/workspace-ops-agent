# Getting Started (Beginner Guide)

You do **not** need any API key to try this project. It ships with a built-in **mock AI**
that runs the full workflow and the prompt-injection attack offline. An API key is only
needed if you want a *real* AI model to make the decisions.

---

## Step 0 — Install the basics (one time)

1. **Python 3.11 or newer** — download from <https://www.python.org/downloads/>.
   On Windows, tick **"Add python.exe to PATH"** in the installer.
   Check it worked: open a terminal (Windows: *PowerShell*, Mac: *Terminal*) and run
   ```
   python --version
   ```
   (On Mac/Linux you may need `python3` instead of `python`.)
2. **Git** — <https://git-scm.com/downloads>

## Step 1 — Get the code and install it

```bash
git clone https://github.com/<your-username>/workspace-ops-agent.git
cd workspace-ops-agent

python -m venv .venv
# Windows PowerShell:   .venv\Scripts\Activate.ps1
# Mac / Linux:          source .venv/bin/activate

python -m pip install -e ".[dev]"
```

A virtual environment (`.venv`) keeps this project's packages separate from the rest of your computer.

## Step 2 — Run the tests (proves everything works)

```bash
python -m pytest
```
You should see `24 passed`.

## Step 3 — Run the two demos (no API key, no internet)

**Demo A — normal work: read sheet → check calendar → book slot → draft email → send after approval**
```bash
workspace-ops demo --scenario workflow
```
When it pauses with `HUMAN APPROVAL REQUIRED`, read the email, then type:
- `a` to approve (the email is written to `workspace_runtime/demo_session/outbox/sent/` — nothing is really sent)
- `e` to edit the subject/body, or
- `r` to reject

**Demo B — the attack: a poisoned spreadsheet tries to make the AI email a secret to a stranger**
```bash
workspace-ops demo --scenario injection
```
You will see the email get **blocked automatically** before you are even asked.

**Check nobody tampered with the log:**
```bash
workspace-ops verify-audit workspace_runtime/demo_session/audit_log.jsonl
```

> Run these commands from the project's main folder (the one containing `sample_workspace/`).

---

## Step 4 (optional) — Use a real AI model

You need **one** of these API keys. Each is a password-like string that lets the program talk to that company's AI. **Never paste it into code, screenshots, or GitHub.**

| Provider | Where to get a key | Variable name |
| --- | --- | --- |
| Google Gemini (has a free tier — easiest start) | <https://aistudio.google.com/apikey> | `GEMINI_API_KEY` |
| OpenAI | <https://platform.openai.com/api-keys> | `OPENAI_API_KEY` |
| Anthropic (Claude) | <https://console.anthropic.com/> | `ANTHROPIC_API_KEY` |

1. Copy the example settings file:
   - Windows: `copy .env.example .env`
   - Mac/Linux: `cp .env.example .env`
2. Open `.env` in any text editor, remove the `#` in front of your provider's key line and paste your key, e.g.
   ```
   GEMINI_API_KEY=AIza...your-key...
   ```
   (`.env` is already in `.gitignore`, so it will not be uploaded to GitHub.)
3. Run:
   ```bash
   workspace-ops run --provider gemini "Read clients.csv and draft a follow-up email to elena.vance@partner.example about the Northstar Labs renewal."
   ```
   Replace `gemini` with `openai` or `anthropic` if you used those keys.

The agent will still stop and ask **you** before anything is sent.

### Only these email domains are allowed
By default emails can only go to `acme.example` and `partner.example` (a safety feature).
To use your own domain, edit this line in `.env`:
```
ALLOWED_RECIPIENT_DOMAINS=gmail.com
```

## Step 5 (optional) — Send real emails
By default "sending" just saves a `.eml` file. To send for real, add SMTP settings to `.env`
(for Gmail: turn on 2-Step Verification, then create an **App Password** at
<https://myaccount.google.com/apppasswords>):
```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=you@gmail.com
SMTP_PASSWORD=your-16-char-app-password
SMTP_FROM=you@gmail.com
ALLOWED_RECIPIENT_DOMAINS=gmail.com
```
Test with your own address first.

---

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `python: command not found` | Use `python3`, or reinstall Python and tick "Add to PATH". |
| `workspace-ops: command not found` | Activate the virtual environment (Step 1), or use `python -m workspace_ops.cli ...` with `PYTHONPATH=src`. |
| `Configuration error: ... API_KEY is required` | The key is missing from `.env`, or the line still starts with `#`. |
| `LLM API HTTP 429` | Rate limit / free quota used up — wait a minute (retries are automatic) or try another provider. |
| `Recipient domain ... is not in allowed_recipient_domains` | Working as designed — add the domain to `ALLOWED_RECIPIENT_DOMAINS`. |
| Approval prompt is rejected immediately | You are not in an interactive terminal (e.g. piped input). Run it directly in a terminal. |

---

# Putting it on GitHub

1. Create a free account at <https://github.com>.
2. Click **+ → New repository**. Name it `workspace-ops-agent`, set it to **Public**, and do **not** tick "Add a README" (you already have one). Click **Create repository**.
3. In your project folder run (replace `<your-username>`):
   ```bash
   git init -b main
   git add .
   git status        # check that .env and workspace_runtime/ are NOT listed
   git commit -m "Initial commit: Workspace Ops Agent"
   git remote add origin https://github.com/<your-username>/workspace-ops-agent.git
   git push -u origin main
   ```
   GitHub will ask you to sign in; use a **Personal Access Token** as the password
   (GitHub → Settings → Developer settings → Personal access tokens), or install
   **GitHub Desktop** (<https://desktop.github.com/>) and use "Add local repository → Publish".
4. On the repo page, edit the **About** box: add a description and topics such as
   `llm-agent`, `prompt-injection`, `human-in-the-loop`, `ai-safety`.
5. Edit `LICENSE` (replace "Workspace Ops Agent Contributors" with your name) and replace
   `<your-public-repo-url>` in `README.md` with your real URL.
