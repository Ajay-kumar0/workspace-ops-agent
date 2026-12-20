"""Tool definitions and gated execution registry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from workspace_ops.models import ApprovalToken, RiskTier, ToolCall, ToolResult
from workspace_ops.security.approval import ApprovalGate
from workspace_ops.security.injection_detector import scan_for_prompt_injection

ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class ToolDefinition:
    """Metadata, JSON schema, risk tier, and handler for a workspace tool."""

    name: str
    description: str
    parameters_schema: dict[str, Any]
    risk_tier: RiskTier
    handler: ToolHandler
    untrusted_output: bool = False

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema,
            },
        }


class ToolRegistry:
    """Central registry that prevents unapproved execution of gated tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> ToolDefinition:
        if name not in self._tools:
            raise KeyError(f"Unknown tool: '{name}'")
        return self._tools[name]

    def list_tools(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    def openai_schemas(self) -> list[dict[str, Any]]:
        return [tool.to_openai_schema() for tool in self._tools.values()]

    def execute_gated(
        self,
        tool_call: ToolCall,
        effective_arguments: dict[str, Any],
        requires_approval: bool,
        approval_gate: ApprovalGate,
        approval_token: ApprovalToken | None,
        session_id: str,
    ) -> ToolResult:
        """Verify cryptographic approval if required, then run tool and scan output."""
        tool = self.get(tool_call.name)

        if requires_approval:
            approval_gate.verify_and_consume(
                token=approval_token,
                session_id=session_id,
                tool_name=tool.name,
                arguments=effective_arguments,
            )

        try:
            output = tool.handler(effective_arguments)
            findings = scan_for_prompt_injection(output) if tool.untrusted_output else []
            return ToolResult(
                tool_call_id=tool_call.id,
                tool_name=tool.name,
                success=True,
                output=output,
                untrusted_data=tool.untrusted_output,
                source_label=f"tool:{tool.name}" if tool.untrusted_output else None,
                injection_findings=findings,
            )
        except Exception as exc:  # noqa: BLE001
            return ToolResult(
                tool_call_id=tool_call.id,
                tool_name=tool.name,
                success=False,
                output={},
                untrusted_data=False,
                error=str(exc),
            )
