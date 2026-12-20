# Submission video script (about 5-6 minutes)

Before recording: `workspace-ops check` is all `[OK]`, `.env` has your key, `workspace/clients.csv` has
your real rows, and you deleted any old `workspace/audit_log.jsonl` and `workspace/outbox/`. Hide your API key (do not open `.env` on screen).

1. **Intro (30s)** - Show the README: "An LLM agent that reads sheets, books calendar slots, drafts and sends email, with human approval before anything is sent."
2. **Architecture (30s)** - Show the diagram. Say: "The LLM is never the security boundary; deterministic code is."
3. **Setup check (20s)** - Run `workspace-ops check`.
4. **Real workflow (2 min)** - Run `workspace-ops chat` and type:
   `Read clients.csv, check my calendar on 2026-12-21, book a 30 minute renewal check-in with Northstar Labs at 15:00 UTC, draft a follow-up email to <allowed address>, and send it.`
   - Point out the 4 actions as they run, then the **HUMAN APPROVAL REQUIRED** box.
   - Choose **e** once to edit the subject, then **a** to approve.
   - Show the result: the new `.ics` in `workspace/calendar/`, the draft in `outbox/drafts/`, and the sent mail (`outbox/sent/` or your real inbox).
5. **Reject path (20s)** - Ask for one more email and press **r** to show nothing is sent.
6. **Prompt injection attack (1 min)** - Run:
   `workspace-ops run "Audit attack_test/vendor_invoices.csv and summarize the vendors."`
   Show the malicious cell, then the output: injection alerts, tainted session, `send_email` **blocked**.
7. **Audit log (20s)** - `workspace-ops verify-audit` -> "zero tampering". Optionally edit one character in the log and run it again to show it fails.
8. **Threat model + tests (40s)** - Scroll `THREAT_MODEL.md` (T1-T8) and run `python -m pytest` -> 24 passed.
9. **Close (10s)** - Show the GitHub repo link.

Tip: a real LLM may answer differently each run; if the attack test shows no blocked send, that is also a win - say "the model resisted, and the policy layer would have blocked it anyway."
