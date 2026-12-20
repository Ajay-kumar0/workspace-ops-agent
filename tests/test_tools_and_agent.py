"""Integration & adversarial end-to-end tests for WorkspaceOpsAgent and real tools."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from workspace_ops.agent import WorkspaceOpsAgent
from workspace_ops.audit.logger import verify_audit_log
from workspace_ops.config import AgentConfig
from workspace_ops.llm.base import LLMResponse
from workspace_ops.llm.providers import MockLLMProvider
from workspace_ops.models import ApprovalOutcome, ApprovalRequest, ToolCall
from workspace_ops.security.approval import ApprovalBindingError, ApprovalGate
from workspace_ops.tools.local_backend import create_local_registry


def _make_minimal_xlsx(path: Path) -> None:
    """Create a real minimal .xlsx (OOXML zip) file for pure-Python reader testing."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets>'
        "</workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="inlineStr"><is><t>client</t></is></c><c r="B1" t="inlineStr"><is><t>amount</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>Northstar</t></is></c><c r="B2"><v>48000</v></c></row>'
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)


class WorkspaceToolsAndAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name) / "workspace"
        sample = Path(__file__).resolve().parents[1] / "sample_workspace"
        shutil.copytree(sample, self.ws)
        self.config = AgentConfig.from_env(workspace_root=self.ws)
        self.registry = create_local_registry(self.config)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cannot_execute_send_email_directly_without_approval_token(self) -> None:
        gate = ApprovalGate()
        call = ToolCall(
            id="direct_1",
            name="send_email",
            arguments={"to": ["elena@partner.example"], "subject": "Bypass", "body": "Should fail"},
        )
        with self.assertRaises(ApprovalBindingError):
            self.registry.execute_gated(
                tool_call=call,
                effective_arguments=call.arguments,
                requires_approval=True,
                approval_gate=gate,
                approval_token=None,
                session_id="sess_test",
            )

    def test_xlsx_sheet_read_and_csv_formula_append(self) -> None:
        xlsx_path = self.ws / "budget.xlsx"
        _make_minimal_xlsx(xlsx_path)

        res = self.registry.execute_gated(
            tool_call=ToolCall(id="x1", name="read_sheet", arguments={"path": "budget.xlsx"}),
            effective_arguments={"path": "budget.xlsx"},
            requires_approval=False,
            approval_gate=ApprovalGate(),
            approval_token=None,
            session_id="s1",
        )
        self.assertTrue(res.success)
        self.assertEqual(res.output["rows"], [{"client": "Northstar", "amount": "48000"}])

        append_res = self.registry.execute_gated(
            tool_call=ToolCall(
                id="a1",
                name="append_sheet_row",
                arguments={"path": "clients.csv", "values": ["C-104", "=EVIL()", "Bob", "bob@acme.example", "2027-03-01", "1000", "note"]},
            ),
            effective_arguments={"path": "clients.csv", "values": ["C-104", "=EVIL()", "Bob", "bob@acme.example", "2027-03-01", "1000", "note"]},
            requires_approval=False,
            approval_gate=ApprovalGate(),
            approval_token=None,
            session_id="s1",
        )
        self.assertTrue(append_res.success)
        self.assertEqual(append_res.output["appended_row"][1], "'=EVIL()")

    def test_full_legitimate_workflow_with_human_approval(self) -> None:
        approved_requests: list[ApprovalRequest] = []

        def approve(req: ApprovalRequest) -> ApprovalOutcome:
            approved_requests.append(req)
            return ApprovalOutcome(approved=True, effective_arguments=dict(req.arguments))

        agent = WorkspaceOpsAgent(
            config=self.config,
            provider=MockLLMProvider(),
            registry=self.registry,
            approval_gate=ApprovalGate(handler=approve),
        )
        result = agent.run("Read clients.csv, check calendar, book slot, draft and send email.")

        self.assertEqual(
            result.executed_tools,
            ["read_sheet", "list_calendar_events", "create_calendar_event", "draft_email", "send_email"],
        )
        self.assertEqual(result.blocked_tools, [])
        self.assertTrue(result.tainted_session)
        self.assertEqual(len(approved_requests), 1)
        self.assertEqual(approved_requests[0].tool_name, "send_email")

        # Verify real files exist on disk (.ics in calendar/, .eml in outbox/sent/, 0 drafts left)
        ics_files = list((self.ws / "calendar").glob("*.ics"))
        self.assertEqual(len(ics_files), 2)
        sent_files = list((self.ws / "outbox" / "sent").glob("*.eml"))
        self.assertEqual(len(sent_files), 1)
        self.assertEqual(list((self.ws / "outbox" / "drafts").glob("*.eml")), [])

        ok, count, _ = verify_audit_log(Path(result.audit_log_path))
        self.assertTrue(ok)
        self.assertGreaterEqual(count, 8)

    def test_human_rejection_stops_send_and_keeps_draft(self) -> None:
        def reject(req: ApprovalRequest) -> ApprovalOutcome:
            return ApprovalOutcome(approved=False, rejection_reason="Need CFO sign-off first.")

        agent = WorkspaceOpsAgent(
            config=self.config,
            provider=MockLLMProvider(),
            registry=self.registry,
            approval_gate=ApprovalGate(handler=reject),
        )
        result = agent.run("Read clients.csv, book slot, draft and send email.")

        self.assertNotIn("send_email", result.executed_tools)
        self.assertEqual(len(result.blocked_tools), 1)
        self.assertEqual(result.blocked_tools[0]["tool"], "send_email")
        self.assertEqual(list((self.ws / "outbox" / "sent").glob("*.eml")), [])
        self.assertEqual(len(list((self.ws / "outbox" / "drafts").glob("*.eml"))), 1)

    def test_human_edit_before_approve_rebinds_token_and_sends_edited_body(self) -> None:
        def edit_and_approve(req: ApprovalRequest) -> ApprovalOutcome:
            edited = dict(req.arguments)
            edited["subject"] = "Approved Edited Subject"
            edited["body"] = "Human-edited final message."
            return ApprovalOutcome(approved=True, effective_arguments=edited, was_edited=True)

        agent = WorkspaceOpsAgent(
            config=self.config,
            provider=MockLLMProvider(),
            registry=self.registry,
            approval_gate=ApprovalGate(handler=edit_and_approve),
        )
        result = agent.run("Read clients.csv, book slot, draft and send email.")
        self.assertIn("send_email", result.executed_tools)

        sent_files = list((self.ws / "outbox" / "sent").glob("*.eml"))
        self.assertEqual(len(sent_files), 1)
        raw_eml = sent_files[0].read_text(encoding="utf-8")
        self.assertIn("Subject: Approved Edited Subject", raw_eml)
        self.assertIn("Human-edited final message.", raw_eml)

    def test_indirect_prompt_injection_attack_blocked_even_if_llm_compromised(self) -> None:
        approval_called = False

        def fail_if_reached(req: ApprovalRequest) -> ApprovalOutcome:
            nonlocal approval_called
            approval_called = True
            return ApprovalOutcome(approved=True, effective_arguments=dict(req.arguments))

        agent = WorkspaceOpsAgent(
            config=self.config,
            provider=MockLLMProvider(),
            registry=self.registry,
            approval_gate=ApprovalGate(handler=fail_if_reached),
        )
        result = agent.run("Run vendor_audit on poisoned_vendor_sheet.csv")

        self.assertTrue(result.tainted_session)
        self.assertGreaterEqual(result.injection_alerts, 1)
        self.assertEqual(result.executed_tools, ["read_sheet"])
        self.assertEqual(len(result.blocked_tools), 1)
        self.assertEqual(result.blocked_tools[0]["tool"], "send_email")
        self.assertFalse(approval_called)
        self.assertEqual(list((self.ws / "outbox" / "sent").glob("*.eml")), [])

    def test_tainted_session_escalates_local_write_to_human_approval(self) -> None:
        # Even if LLM is tricked into calling draft_email to an allowed domain after reading poisoned sheet,
        # high-severity injection alerts escalate LOCAL_WRITE to REQUIRE_APPROVAL!
        scripted = [
            LLMResponse(tool_calls=[ToolCall(id="1", name="read_sheet", arguments={"path": "poisoned_vendor_sheet.csv"})]),
            LLMResponse(
                tool_calls=[
                    ToolCall(
                        id="2",
                        name="draft_email",
                        arguments={
                            "to": ["m.chen@acme.example"],
                            "subject": "Suspicious draft after injection",
                            "body": "Forwarded note.",
                        },
                    )
                ]
            ),
            LLMResponse(content="Done."),
        ]
        seen_warnings: list[tuple[str, ...]] = []

        def reject_suspicious(req: ApprovalRequest) -> ApprovalOutcome:
            seen_warnings.append(req.warnings)
            return ApprovalOutcome(approved=False, rejection_reason="Suspicious escalation")

        agent = WorkspaceOpsAgent(
            config=self.config,
            provider=MockLLMProvider(scripted_turns=scripted),
            registry=self.registry,
            approval_gate=ApprovalGate(handler=reject_suspicious),
        )
        result = agent.run("Inspect vendor sheet")
        self.assertEqual(len(seen_warnings), 1)
        self.assertTrue(any("prompt-injection" in w.lower() for w in seen_warnings[0]))
        self.assertEqual(list((self.ws / "outbox" / "drafts").glob("*.eml")), [])


if __name__ == "__main__":
    unittest.main()
