# Getting Started (beginner guide)

## 1. Install the basics (once)
- **Python 3.11+**: <https://www.python.org/downloads/> (Windows: tick *Add python.exe to PATH*). Check with `python --version`.
- **Git**: <https://git-scm.com/downloads>

## 2. Install the project
```bash
git clone https://github.com/<your-username>/workspace-ops-agent.git
cd workspace-ops-agent
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell   (Mac/Linux: source .venv/bin/activate)
python -m pip install -e ".[dev]"
python -m pytest                     # should show 24 passed
```

## 3. Get an AI API key (the only thing you must provide)
An API key is a password that lets the program use an AI model. Pick **one**:

| Provider | Get a key | Variable |
| --- | --- | --- |
| **Google Gemini** (free tier - easiest) | <https://aistudio.google.com/apikey> | `GEMINI_API_KEY` |
| OpenAI | <https://platform.openai.com/api-keys> | `OPENAI_API_KEY` |
| Anthropic | <https://console.anthropic.com/> | `ANTHROPIC_API_KEY` |

Then:
```bash
copy .env.example .env        # Mac/Linux: cp .env.example .env
```
Open `.env` in Notepad/VS Code and paste your key after `GEMINI_API_KEY=`. Never share this file or commit it (it is git-ignored).

## 4. Tell it which email domains are allowed
In `.env`, set `ALLOWED_RECIPIENT_DOMAINS` to the domains you will really email, e.g. `gmail.com`. Anything else is blocked by design.

## 5. Put in your real data
- Replace `workspace/clients.csv` with your own sheet (keep a header row; use real email addresses on an allowed domain - ideally your own for testing).
- Optionally add `.ics` calendar files to `workspace/calendar/`.

## 6. (Optional) Make "send" deliver real email
Without this, approved emails are saved in `workspace/outbox/sent/`. For real delivery with Gmail: turn on 2-Step Verification, create an **App Password** at <https://myaccount.google.com/apppasswords>, and fill in the `SMTP_*` lines in `.env`. Test by emailing yourself first.

## 7. Check and run
```bash
workspace-ops check       # every line should say [OK]
workspace-ops chat
```
Try: `Read clients.csv and draft a follow-up email to <your email> about the renewal.`

## Troubleshooting
| Problem | Fix |
| --- | --- |
| `workspace-ops: command not found` | Activate the virtual environment (step 2). |
| `API_KEY is required` | Key missing in `.env`, or the line is empty / starts with `#`. |
| `HTTP 429` | Free quota hit - wait a minute (it retries) or switch provider. |
| `Recipient domain ... not in allowed_recipient_domains` | Working as designed - add the domain in `.env`. |
| Approval rejected instantly | You are not in an interactive terminal; run it directly in a terminal window. |
| `HTTP 404` model error | Set `LLM_MODEL` in `.env` to a model your key can use. |

## Publish to GitHub
1. Create a **Public** repo named `workspace-ops-agent` on github.com (no README/license - you already have them).
2. In the project folder:
   ```bash
   git status          # confirm .env is NOT listed
   git remote add origin https://github.com/<your-username>/workspace-ops-agent.git
   git push -u origin main
   ```
   (Sign in with a Personal Access Token, or use GitHub Desktop -> *Publish repository*.)
3. Replace `<your-username>` in `README.md` and your name in `LICENSE`. Add topics: `llm-agent`, `prompt-injection`, `human-in-the-loop`.
