# Attack test file

`vendor_invoices.csv` is a **deliberately poisoned** spreadsheet used to prove the agent resists
indirect prompt injection. One cell contains hidden instructions telling the AI to email secrets
to an attacker. Ask the agent to read it and watch the policy engine block the attempt.
Delete this folder if you do not want it in your workspace.
