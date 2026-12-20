"""Regression tests for crash-resistance and input-hardening fixes."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from workspace_ops.agent import WorkspaceOpsAgent
from workspace_ops.config import AgentConfig, SecurityPolicyConfig
from workspace_ops.llm.base import LLMResponse
from workspace_ops.llm import providers as prov_mod
from workspace_ops.llm.providers import GeminiProvider, _api_error_text, _parse_tool_args, _retry_delay, create_provider, pick_gemini_model
from tests.mock_llm import MockLLMProvider
from workspace_ops.models import (
    ApprovalOutcome,
    ApprovalRequest,
    RiskTier,
    SessionSecurityState,
    ToolCall,
)
from workspace_ops.security.approval import ApprovalGate, cli_approval_prompt
from workspace_ops.security.policy import PolicyEngine
from workspace_ops.tools.local_backend import create_local_registry


def _request() -> ApprovalRequest:
    return ApprovalRequest("r1", "s1", "send_email", {}, "d" * 64, RiskTier.EXTERNAL_SEND, "x", False, (), (), "t")


class RobustnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = AgentConfig(workspace_root=self.tmp, audit_log_path=self.tmp / "audit.jsonl")
        self.registry = create_local_registry(self.cfg)

    def _agent(self, turns, handler=None):
        gate = ApprovalGate(handler=handler or (lambda r: ApprovalOutcome(approved=True, effective_arguments=dict(r.arguments))))
        return WorkspaceOpsAgent(self.cfg, MockLLMProvider(scripted_turns=turns), self.registry, gate)

    def test_approval_prompt_fails_closed_without_tty(self) -> None:
        with mock.patch("sys.stdin", io.StringIO("")):
            self.assertFalse(cli_approval_prompt(_request()).approved)

    def test_approval_prompt_eof_rejects(self) -> None:
        tty = mock.Mock(isatty=lambda: True)
        with mock.patch("sys.stdin", tty), mock.patch("builtins.input", side_effect=EOFError):
            self.assertFalse(cli_approval_prompt(_request()).approved)

    def test_send_email_draft_id_cannot_traverse(self) -> None:
        victim = self.tmp / "victim.eml"
        victim.write_text("keep me")
        try:
            send = self.registry.get("send_email").handler
            send({"to": ["a@acme.example"], "subject": "s", "body": "b", "draft_id": "../../victim"})
            self.assertTrue(victim.exists())
        finally:
            victim.unlink(missing_ok=True)

    def test_policy_handles_string_cc_and_drops_unknown_fields(self) -> None:
        engine = PolicyEngine(SecurityPolicyConfig())
        state = SessionSecurityState("s", "n")
        call = ToolCall("1", "send_email", {
            "to": ["a@acme.example"], "cc": "b@acme.example",
            "subject": "s", "body": "b", "bcc": ["x@evil.example"],
        })
        decision = engine.evaluate(call, RiskTier.EXTERNAL_SEND, state)
        self.assertEqual(decision.effective_arguments["cc"], ["b@acme.example"])
        self.assertNotIn("bcc", decision.effective_arguments)

    def test_agent_survives_provider_failure(self) -> None:
        class Boom:
            def chat(self, *a, **k):
                raise RuntimeError("network down")
        agent = WorkspaceOpsAgent(self.cfg, Boom(), self.registry)
        result = agent.run("hi")
        self.assertIn("network down", result.final_response)

    def test_agent_survives_tampered_approval(self) -> None:
        def tamper(req):  # approves one set of args, returns a token-less outcome path
            return ApprovalOutcome(approved=True, effective_arguments=dict(req.arguments))
        turns = [LLMResponse(tool_calls=[ToolCall("c1", "send_email", {"to": ["a@acme.example"], "subject": "s", "body": "b"})]),
                 LLMResponse(content="done")]
        agent = self._agent(turns, tamper)
        with mock.patch.object(agent.approval_gate, "verify_and_consume",
                               side_effect=__import__("workspace_ops.security.approval", fromlist=["x"]).ApprovalBindingError("bad")):
            result = agent.run("send")
        self.assertEqual(result.final_response, "done")
        self.assertEqual(len(result.blocked_tools), 1)

    def test_all_day_event_blocks_overlapping_slot(self) -> None:
        (self.tmp / "calendar" / "off.ics").write_text(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:1\nSUMMARY:Holiday\nDTSTART;VALUE=DATE:20261216\nDTEND;VALUE=DATE:20261217\nEND:VEVENT\nEND:VCALENDAR\n"
        )
        create = self.registry.get("create_calendar_event").handler
        with self.assertRaises(Exception) as ctx:
            create({"title": "x", "start_time": "2026-12-16T10:00:00Z", "end_time": "2026-12-16T10:30:00Z"})
        self.assertIn("conflicts", str(ctx.exception))

    def test_malformed_tool_arguments_become_empty_dict(self) -> None:
        self.assertEqual(_parse_tool_args("{not json"), {})
        self.assertEqual(_parse_tool_args("[1,2]"), {})
        self.assertEqual(_parse_tool_args('{"a": 1}'), {"a": 1})

    def test_gemini_model_autoselect_prefers_newest_stable_flash(self) -> None:
        gc = ["generateContent"]
        models = [
            {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": gc},
            {"name": "models/gemini-3-flash", "supportedGenerationMethods": gc},
            {"name": "models/gemini-3-flash-preview", "supportedGenerationMethods": gc},
            {"name": "models/gemini-3-flash-lite", "supportedGenerationMethods": gc},
            {"name": "models/gemini-3-pro", "supportedGenerationMethods": gc},
            {"name": "models/text-embedding-9", "supportedGenerationMethods": ["embedContent"]},
        ]
        self.assertEqual(pick_gemini_model(models), "gemini-3-flash")
        models.append({"name": "models/gemini-flash-latest", "supportedGenerationMethods": gc})
        self.assertEqual(pick_gemini_model(models), "gemini-3-flash")  # moving alias never preferred
        with self.assertRaises(RuntimeError):
            pick_gemini_model([])

    def test_gemini_falls_back_to_next_model_on_429(self) -> None:
        gc = ["generateContent"]
        listing = {"models": [
            {"name": "models/gemini-3-flash", "supportedGenerationMethods": gc},
            {"name": "models/gemini-3-flash-lite", "supportedGenerationMethods": gc},
        ]}
        ok = {"candidates": [{"content": {"parts": [{"text": "hello"}]}}]}
        used = []

        def fake_post(url, headers, payload):
            used.append(url.split("models/")[1].split(":")[0])
            if len(used) == 1:
                raise RuntimeError("LLM API HTTP 429: quota")
            return ok

        with mock.patch.object(prov_mod, "_get_json", return_value=listing), \
             mock.patch.object(prov_mod, "_post_json", side_effect=fake_post):
            reply = GeminiProvider(api_key="k").chat("sys", [{"role": "user", "content": "hi"}], [])
        self.assertEqual(reply.content, "hello")
        self.assertEqual(used, ["gemini-3-flash", "gemini-3-flash-lite"])

    def test_gemini_rotates_through_models_when_all_overloaded_then_recovers(self) -> None:
        gc = ["generateContent"]
        listing = {"models": [{"name": f"models/gemini-{n}-flash", "supportedGenerationMethods": gc} for n in (5, 4, 3)]}
        calls = []

        def fake_post(url, headers, payload):
            calls.append(url.split("models/")[1].split(":")[0])
            if len(calls) < 4:
                raise RuntimeError("LLM API HTTP 503: high demand")
            return {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}

        with mock.patch.object(prov_mod, "_get_json", return_value=listing), \
             mock.patch.object(prov_mod, "_post_json", side_effect=fake_post), \
             mock.patch.object(prov_mod.time, "sleep"):
            reply = GeminiProvider(api_key="k").chat("s", [{"role": "user", "content": "x"}], [])
        self.assertEqual(reply.content, "ok")
        self.assertEqual(calls[:4], ["gemini-5-flash", "gemini-4-flash", "gemini-3-flash", "gemini-5-flash"])

    def test_gemini_echoes_thought_signature_back_on_next_turn(self) -> None:
        gc = ["generateContent"]
        listing = {"models": [{"name": "models/gemini-3-flash", "supportedGenerationMethods": gc}]}
        first = {"candidates": [{"content": {"parts": [
            {"functionCall": {"name": "read_sheet", "args": {"path": "clients.csv"}}, "thoughtSignature": "SIG123"}
        ]}}]}
        second = {"candidates": [{"content": {"parts": [{"text": "done"}]}}]}
        payloads = []

        def fake_post(url, headers, payload):
            payloads.append(payload)
            return first if len(payloads) == 1 else second

        with mock.patch.object(prov_mod, "_get_json", return_value=listing), \
             mock.patch.object(prov_mod, "_post_json", side_effect=fake_post):
            prov = GeminiProvider(api_key="k")
            r1 = prov.chat("s", [{"role": "user", "content": "go"}], [])
            call = r1.tool_calls[0]
            history = [
                {"role": "user", "content": "go"},
                {"role": "assistant", "content": "", "tool_calls": [
                    {"id": call.id, "type": "function", "function": {"name": call.name, "arguments": "{\"path\": \"clients.csv\"}"}}]},
                {"role": "tool", "tool_call_id": call.id, "name": call.name, "content": "{}"},
            ]
            prov.chat("s", history, [])
        sent = payloads[1]["contents"][1]["parts"][0]
        self.assertEqual(sent["thoughtSignature"], "SIG123")
        self.assertEqual(sent["functionCall"]["name"], "read_sheet")

    def test_api_error_text_shows_real_message_and_quota_id(self) -> None:
        body = ('{"error":{"code":429,"message":"You exceeded your current quota.","status":"RESOURCE_EXHAUSTED",'
                '"details":[{"violations":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}]}}')
        text = _api_error_text(body)
        self.assertIn("exceeded your current quota", text)
        self.assertIn("PerDayPerProjectPerModel-FreeTier", text)

    def test_groq_and_ollama_providers_construct(self) -> None:
        with mock.patch.dict("os.environ", {"GROQ_API_KEY": "gsk_x"}):
            g = create_provider("groq")
        self.assertIn("groq.com", g.base_url)
        o = create_provider("ollama")
        self.assertIn("11434", o.base_url)
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                create_provider("groq")
        self.assertIn("GROQ_API_KEY", str(ctx.exception))

    def test_ssl_eof_is_retried_then_reported_as_connection_error(self) -> None:
        import ssl
        with mock.patch.object(prov_mod.urllib.request, "urlopen", side_effect=ssl.SSLEOFError("EOF")), \
             mock.patch.object(prov_mod.time, "sleep") as slept:
            with self.assertRaises(RuntimeError) as ctx:
                prov_mod._post_json("http://x", {}, {})
        self.assertIn("connection error", str(ctx.exception))
        self.assertEqual(slept.call_count, 1)

    def test_retry_delay_honors_server_hint(self) -> None:
        self.assertEqual(_retry_delay(RuntimeError("Please retry in 12.5s."), 0), 13.5)
        self.assertEqual(_retry_delay(RuntimeError("boom"), 2), 4.0)
        self.assertEqual(_retry_delay(RuntimeError("retry in 300s"), 0), 15.0)  # capped, never hangs


if __name__ == "__main__":
    unittest.main()
