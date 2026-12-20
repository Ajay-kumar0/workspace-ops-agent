"""Pure-Python HTTPS adapters for OpenAI, Anthropic, and Gemini."""

from __future__ import annotations

import json
import os
import re
import uuid
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from workspace_ops.llm.base import LLMProvider, LLMResponse
from workspace_ops.models import ToolCall


# Some API gateways (e.g. Cloudflare in front of Groq) reject Python's default "Python-urllib" agent with
# HTTP 403 "error code: 1010", so always identify ourselves.
_USER_AGENT = "workspace-ops-agent/0.1 (+https://github.com)"


def _with_ua(headers: dict[str, str]) -> dict[str, str]:
    return {"User-Agent": _USER_AGENT, "Accept": "application/json", **headers}


_RETRYABLE_HTTP = {408, 409, 429, 500, 502, 503, 504, 529}
_MAX_ATTEMPTS = 4


def _parse_tool_args(raw: Any) -> dict[str, Any]:
    """Tolerantly decode tool arguments; malformed JSON becomes {} so policy/validation reports it."""
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


_MAX_WAIT_SECONDS = 15.0  # never sit silently longer than this for a single retry


def _api_error_text(detail: str) -> str:
    """Human-readable one-liner from an API error body (message + which quota was hit, if given)."""
    try:
        err = json.loads(detail).get("error", {})
        text = str(err.get("message") or detail)
    except (ValueError, AttributeError):
        text = detail
    text = " ".join(text.split())[:300]
    quota = re.search(r'"quotaId"\s*:\s*"([^"]+)"', detail)
    if quota:
        text += f" [quota: {quota.group(1)}]"
    return text


def _server_retry_hint(error: Exception) -> float | None:
    hint = getattr(error, "hint", None)
    if hint is not None:
        return hint
    match = re.search(r"retry(?: in|Delay\"?:?\s*\")\s*([0-9.]+)\s*s", str(error), re.I)
    return float(match.group(1)) if match else None


def _retry_delay(error: Exception, attempt: int) -> float:
    """Backoff seconds; honors server 'retry in Ns' hints, capped so the CLI never appears frozen."""
    hint = _server_retry_hint(error)
    if hint is not None:
        return min(hint + 1, _MAX_WAIT_SECONDS)
    return float(min(2 ** attempt, 8))


def _post_json(
    url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float = 40
) -> dict[str, Any]:
    """POST JSON with timeout and exponential backoff on rate limits / transient failures."""
    body = json.dumps(payload).encode("utf-8")
    last_error: Exception | None = None
    for attempt in range(_MAX_ATTEMPTS):
        req = urllib.request.Request(url, data=body, headers=_with_ua(headers), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:2000]
            last_error = RuntimeError(f"LLM API HTTP {exc.code}: {_api_error_text(detail)}")
            last_error.hint = _server_retry_hint(RuntimeError(detail))  # type: ignore[attr-defined]
            if exc.code not in _RETRYABLE_HTTP:
                raise last_error from exc
            hint = _server_retry_hint(last_error)
            # Long server-requested waits (or a zero quota) will not clear in seconds: fail fast so the caller
            # can switch model/provider or tell the user, instead of hanging.
            if exc.code == 429 and (attempt >= 1 or (hint is not None and hint > 20) or "limit: 0" in detail):
                raise last_error from exc
            if exc.code in (500, 503, 529) and attempt >= 1:
                raise last_error from exc
        except OSError as exc:  # URLError, timeouts, resets and SSL errors are all OSError subclasses
            last_error = RuntimeError(f"LLM API connection error: {exc}")
            if attempt >= 1:  # a model that timed out twice will not recover in seconds: let the caller switch
                raise last_error from exc
        if attempt < _MAX_ATTEMPTS - 1:
            wait = _retry_delay(last_error, attempt)
            print(f"  ... LLM busy/rate-limited, retrying in {wait:.0f}s", file=sys.stderr, flush=True)
            time.sleep(wait)
    assert last_error is not None
    raise last_error


def _get_json(url: str, headers: dict[str, str]) -> dict[str, Any]:
    req = urllib.request.Request(url, headers=_with_ua(headers), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        raise RuntimeError(f"LLM API HTTP {exc.code}: {_api_error_text(detail)}") from exc


def gemini_model_candidates(models: list[dict[str, Any]]) -> list[str]:
    """Usable models, best first: stable Flash, preview Flash, Flash-Lite, then anything else."""
    skip = ("image", "tts", "live", "audio", "embedding", "thinking", "exp", "robotics", "computer", "customtools")
    names = [
        m["name"].removeprefix("models/")
        for m in models
        if "generateContent" in m.get("supportedGenerationMethods", [])
    ]
    flash = sorted(
        (n for n in names if "flash" in n and "lite" not in n and not any(w in n for w in skip)), reverse=True
    )
    lite = sorted((n for n in names if "flash" in n and "lite" in n and not any(w in n for w in skip)), reverse=True)
    # Pinned names first; moving aliases ('-latest') point at heavier models that can be slow, so they go last.
    pinned = [x for x in flash if "latest" not in x]
    aliases = [x for x in flash if "latest" in x]
    ordered: list[str] = []
    for n in [x for x in pinned if "preview" not in x] + pinned + lite + aliases + sorted(names, reverse=True):
        if n not in ordered:
            ordered.append(n)
    if not ordered:
        raise RuntimeError("No Gemini model supporting generateContent is available for this API key.")
    return ordered


def pick_gemini_model(models: list[dict[str, Any]]) -> str:
    return gemini_model_candidates(models)[0]


def openai_compatible_model_candidates(models: list[dict[str, Any]]) -> list[str]:
    """Rank chat models from an OpenAI-style /models listing (used for Groq): big general models first."""
    skip = ("whisper", "tts", "guard", "safeguard", "embed", "orpheus", "playai", "moderation", "transcribe", "image", "vision-preview")
    ids = [
        m["id"]
        for m in models
        if m.get("active", True) and not any(w in m["id"].lower() for w in skip)
    ]
    tiers = ("gpt-oss-120b", "llama-3.3", "llama-4", "kimi", "qwen", "gpt-oss-20b", "70b", "versatile", "llama")

    def score(name: str) -> tuple[int, str]:
        low = name.lower()
        for rank, key in enumerate(tiers):
            if key in low:
                return (rank, low)
        return (len(tiers), low)

    return sorted(ids, key=score)


class OpenAIProvider:
    """OpenAI Chat Completions API (also compatible with OpenRouter, Ollama, vLLM)."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        key_name: str = "OPENAI_API_KEY",
        timeout: float = 40,
        auto_model: bool = False,
    ) -> None:
        self.key_name = key_name
        self.timeout = timeout
        # auto_model: ask the server which models exist (names are retired often) instead of trusting a fixed one.
        self._auto = auto_model
        self._candidates: list[str] = []
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.model = model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        self.base_url = (base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        if not self.api_key:
            raise ValueError(f"{self.key_name} is required (set it in your .env file).")

    def chat(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        formatted = [{"role": "system", "content": system_prompt}, *messages]
        data = self._request(formatted, tools)
        message = data["choices"][0]["message"]
        calls: list[ToolCall] = []
        for raw in message.get("tool_calls") or []:
            fn = raw["function"]
            calls.append(
                ToolCall(id=raw["id"], name=fn["name"], arguments=_parse_tool_args(fn.get("arguments")))
            )
        return LLMResponse(content=message.get("content") or "", tool_calls=calls)


    def _ensure_model(self) -> None:
        if not self._auto or self._candidates:
            return
        data = _get_json(f"{self.base_url}/models", {"Authorization": f"Bearer {self.api_key}"})
        self._candidates = openai_compatible_model_candidates(data.get("data", []))[:6]
        if not self._candidates:
            raise RuntimeError("The provider lists no usable chat models for this API key.")
        self.model = self._candidates[0]

    def _request(self, formatted: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        self._ensure_model()
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        tried = 0
        while True:
            payload: dict[str, Any] = {
                "model": self.model,
                "messages": formatted,
                "temperature": 0.1,
                **({"tools": tools, "tool_choice": "auto"} if tools else {}),
            }
            try:
                return _post_json(f"{self.base_url}/chat/completions", headers, payload, timeout=self.timeout)
            except RuntimeError as exc:
                tried += 1
                text = str(exc).lower()
                retryable = any(c in text for c in ("http 404", "http 429", "http 503", "http 500", "timed out", "connection error")) or (
                    "http 400" in text and ("tool" in text or "function" in text)
                )
                if not (self._auto and retryable and tried < 6 and len(self._candidates) > 1):
                    raise RuntimeError(f"{exc} [model={self.model}]") from exc
                failed = self._candidates.pop(0)
                self._candidates.append(failed)
                self.model = self._candidates[0]
                print(f"  ... {str(exc)[:70].strip()} - trying model {self.model}", file=sys.stderr, flush=True)


class AnthropicProvider:
    """Anthropic Messages API adapter with tool use."""

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model or os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5")
        if not self.api_key:
            raise ValueError("ANTHROPIC_API_KEY is required for AnthropicProvider.")

    def chat(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        anthropic_tools = [
            {
                "name": t["function"]["name"],
                "description": t["function"]["description"],
                "input_schema": t["function"]["parameters"],
            }
            for t in tools
        ]
        anthropic_msgs: list[dict[str, Any]] = []
        for m in messages:
            role = m["role"]
            if role == "user":
                anthropic_msgs.append({"role": "user", "content": m["content"]})
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc["id"],
                            "name": tc["function"]["name"],
                            "input": _parse_tool_args(tc["function"]["arguments"]),
                        }
                    )
                anthropic_msgs.append({"role": "assistant", "content": blocks})
            elif role == "tool":
                anthropic_msgs.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": m["tool_call_id"],
                                "content": m["content"],
                            }
                        ],
                    }
                )

        data = _post_json(
            "https://api.anthropic.com/v1/messages",
            {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            {
                "model": self.model,
                "max_tokens": 2048,
                "system": system_prompt,
                "messages": anthropic_msgs,
                "tools": anthropic_tools,
            },
        )
        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in data.get("content") or []:
            if block["type"] == "text":
                text_parts.append(block["text"])
            elif block["type"] == "tool_use":
                calls.append(
                    ToolCall(id=block["id"], name=block["name"], arguments=block.get("input") or {})
                )
        return LLMResponse(content="\n".join(text_parts), tool_calls=calls)


class GeminiProvider:
    """Google Gemini REST generateContent adapter with function calling."""

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY", "")
        # Empty = auto-select a currently available model on first use (model names are retired often).
        self.model = model or os.getenv("GEMINI_MODEL", "")
        self._auto = not self.model
        self._candidates: list[str] = []
        # Gemini 3+ returns an opaque 'thoughtSignature' with each function call and requires it to be
        # sent back unchanged on the next turn. Keyed by our (unique) tool-call id.
        self._signatures: dict[str, str] = {}
        if not self.api_key:
            raise ValueError("GEMINI_API_KEY is required for GeminiProvider.")

    def _ensure_model(self) -> None:
        if self.model:
            return
        data = _get_json(
            "https://generativelanguage.googleapis.com/v1beta/models?pageSize=200",
            {"x-goog-api-key": self.api_key},
        )
        self._candidates = gemini_model_candidates(data.get("models", []))[:8]
        self.model = self._candidates[0]

    def chat(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        self._ensure_model()
        declarations = [
            {
                "name": t["function"]["name"],
                "description": t["function"]["description"],
                "parameters": t["function"]["parameters"],
            }
            for t in tools
        ]
        contents: list[dict[str, Any]] = []
        for m in messages:
            role = m["role"]
            if role == "user":
                contents.append({"role": "user", "parts": [{"text": m["content"]}]})
            elif role == "assistant":
                parts: list[dict[str, Any]] = []
                if m.get("content"):
                    parts.append({"text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    part: dict[str, Any] = {
                        "functionCall": {
                            "name": tc["function"]["name"],
                            "args": _parse_tool_args(tc["function"]["arguments"]),
                        }
                    }
                    # Documented placeholder when no real signature exists (e.g. the call came from another model).
                    part["thoughtSignature"] = self._signatures.get(tc["id"], "skip_thought_signature_validator")
                    parts.append(part)
                contents.append({"role": "model", "parts": parts})
            elif role == "tool":
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": m.get("name", "tool"),
                                    "response": {"result": m["content"]},
                                }
                            }
                        ],
                    }
                )

        data = self._generate(contents, declarations, system_prompt)
        candidate = data["candidates"][0]["content"]
        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for idx, part in enumerate(candidate.get("parts") or []):
            if "text" in part:
                text_parts.append(part["text"])
            elif "functionCall" in part:
                fc = part["functionCall"]
                call_id = f"gemini_call_{uuid.uuid4().hex[:10]}"
                if part.get("thoughtSignature"):
                    self._signatures[call_id] = part["thoughtSignature"]
                calls.append(ToolCall(id=call_id, name=fc["name"], arguments=fc.get("args") or {}))
        return LLMResponse(content="\n".join(text_parts), tool_calls=calls)

    def _generate(self, contents: list, declarations: list, system_prompt: str) -> dict[str, Any]:
        """Call generateContent. With an auto-selected model, fall back to the next one on quota/availability errors."""
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            **({"tools": [{"functionDeclarations": declarations}]} if declarations else {}),
        }
        headers = {"Content-Type": "application/json", "x-goog-api-key": self.api_key}
        tried = 0
        while True:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
            try:
                return _post_json(url, headers, payload)
            except RuntimeError as exc:
                tried += 1
                retryable = any(c in str(exc) for c in ("HTTP 429", "HTTP 404", "HTTP 503", "HTTP 500", "timed out", "connection error"))
                if not (self._auto and retryable and tried < 8 and len(self._candidates) > 1):
                    raise RuntimeError(f"{exc} [model={self.model}]") from exc
                # Rotate: failed model goes to the back (overload is usually temporary), next one is tried now.
                failed = self._candidates.pop(0)
                self._candidates.append(failed)
                self.model = self._candidates[0]
                # Signatures are model-specific: after switching models use the documented placeholder.
                for turn in payload["contents"]:
                    for part in turn.get("parts", []):
                        if "thoughtSignature" in part:
                            part["thoughtSignature"] = "skip_thought_signature_validator"
                if tried % len(self._candidates) == 0:
                    print("  ... every model is busy; pausing 10s before another round", file=sys.stderr, flush=True)
                    time.sleep(10)
                print(f"  ... {exc.__str__()[:60].strip()} - trying model {self.model}", file=sys.stderr, flush=True)


def create_provider(provider_name: str, model: str = "") -> LLMProvider:
    """Factory for LLMProvider instances."""
    name = provider_name.strip().lower()
    if name == "openai":
        return OpenAIProvider(model=model or None)
    if name == "groq":  # free-tier friendly, OpenAI-compatible
        pinned = model or os.getenv("GROQ_MODEL", "")
        return OpenAIProvider(
            api_key=os.getenv("GROQ_API_KEY", ""),
            model=pinned,
            base_url=os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
            key_name="GROQ_API_KEY",
            auto_model=not pinned,
        )
    if name == "ollama":  # fully local, no key, no quota
        return OpenAIProvider(
            api_key="ollama",
            model=model or os.getenv("OLLAMA_MODEL", "llama3.1"),
            base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
            key_name="OLLAMA",
            timeout=300,
        )
    if name == "anthropic":
        return AnthropicProvider(model=model or None)
    if name == "gemini":
        return GeminiProvider(model=model or None)
    raise ValueError(f"Unsupported LLM provider '{provider_name}'. Choose gemini, groq, openai, anthropic, or ollama.")
