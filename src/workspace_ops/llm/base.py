"""Base protocol and response types for LLM providers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from workspace_ops.models import ToolCall


@dataclass(frozen=True)
class LLMResponse:
    """Normalized turn response from an LLM provider."""

    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMProvider(Protocol):
    """Unified interface for tool-calling LLM providers."""

    def chat(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        """Send conversation history and tool schemas, returning text and/or tool calls."""
        ...
