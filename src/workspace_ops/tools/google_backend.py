"""Optional Google Workspace API backend (Sheets, Gmail, Calendar).

Requires: pip install ".[google]" and OAuth2 credentials.json.
"""

from __future__ import annotations

import base64
import os
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from workspace_ops.config import AgentConfig
from workspace_ops.models import RiskTier
from workspace_ops.tools.base import ToolDefinition, ToolRegistry

SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/calendar",
]


def _get_google_credentials() -> Any:
    try:
        from google.auth.transport.requests import Request  # type: ignore[import-not-found]
        from google.oauth2.credentials import Credentials  # type: ignore[import-not-found]
        from google_auth_oauthlib.flow import InstalledAppFlow  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Google Workspace backend requires optional dependencies: pip install '.[google]'"
        ) from exc

    creds_file = Path(os.getenv("GOOGLE_CREDENTIALS_FILE", "credentials.json"))
    token_file = Path(os.getenv("GOOGLE_TOKEN_FILE", "token.json"))
    creds = None

    if token_file.exists():
        creds = Credentials.from_authorized_user_file(str(token_file), SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not creds_file.exists():
                raise FileNotFoundError(
                    f"Missing OAuth client secrets file: {creds_file}. "
                    "Set GOOGLE_CREDENTIALS_FILE or use WORKSPACE_BACKEND=local."
                )
            flow = InstalledAppFlow.from_client_secrets_file(str(creds_file), SCOPES)
            creds = flow.run_local_server(port=0)
        token_file.write_text(creds.to_json(), encoding="utf-8")
    return creds


def create_google_registry(config: AgentConfig) -> ToolRegistry:
    """Build a ToolRegistry backed by live Google Sheets, Gmail, and Google Calendar APIs."""
    from googleapiclient.discovery import build  # type: ignore[import-not-found]

    creds = _get_google_credentials()
    sheets_svc = build("sheets", "v4", credentials=creds)
    gmail_svc = build("gmail", "v1", credentials=creds)
    calendar_svc = build("calendar", "v3", credentials=creds)

    def read_sheet(args: dict[str, Any]) -> dict[str, Any]:
        spreadsheet_id = str(args["path"])
        cell_range = str(args.get("range", "A1:Z50"))
        resp = (
            sheets_svc.spreadsheets()
            .values()
            .get(spreadsheetId=spreadsheet_id, range=cell_range)
            .execute()
        )
        values = resp.get("values", [])
        if not values:
            return {"spreadsheet_id": spreadsheet_id, "headers": [], "rows": [], "row_count": 0}
        headers = values[0]
        rows = [
            {headers[i] if i < len(headers) else f"col_{i}": (r[i] if i < len(r) else "") for i in range(len(headers))}
            for r in values[1 : 1 + config.policy.max_sheet_rows]
        ]
        return {"spreadsheet_id": spreadsheet_id, "headers": headers, "rows": rows, "row_count": len(rows)}

    def list_calendar_events(args: dict[str, Any]) -> dict[str, Any]:
        resp = (
            calendar_svc.events()
            .list(calendarId="primary", maxResults=20, singleEvents=True, orderBy="startTime")
            .execute()
        )
        items = [
            {
                "id": item.get("id"),
                "title": item.get("summary", ""),
                "start_time": item.get("start", {}).get("dateTime") or item.get("start", {}).get("date"),
                "end_time": item.get("end", {}).get("dateTime") or item.get("end", {}).get("date"),
                "attendees": [a.get("email") for a in item.get("attendees", [])],
            }
            for item in resp.get("items", [])
        ]
        return {"calendar": "primary", "event_count": len(items), "events": items}

    def create_calendar_event(args: dict[str, Any]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "summary": args["title"],
            "description": args.get("description", ""),
            "start": {"dateTime": args["start_time"]},
            "end": {"dateTime": args["end_time"]},
        }
        if args.get("attendees"):
            body["attendees"] = [{"email": a} for a in args["attendees"]]
        created = calendar_svc.events().insert(calendarId="primary", body=body).execute()
        return {
            "status": "created",
            "event_id": created.get("id"),
            "html_link": created.get("htmlLink"),
            "title": created.get("summary"),
        }

    def _encode_mime(args: dict[str, Any]) -> str:
        msg = EmailMessage()
        msg["To"] = ", ".join(args["to"])
        if args.get("cc"):
            msg["Cc"] = ", ".join(args["cc"])
        msg["Subject"] = args["subject"]
        msg.set_content(args["body"])
        return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")

    def draft_email(args: dict[str, Any]) -> dict[str, Any]:
        raw = _encode_mime(args)
        draft = gmail_svc.users().drafts().create(userId="me", body={"message": {"raw": raw}}).execute()
        return {"status": "drafted", "draft_id": draft.get("id"), "to": args["to"], "subject": args["subject"]}

    def send_email(args: dict[str, Any]) -> dict[str, Any]:
        raw = _encode_mime(args)
        sent = gmail_svc.users().messages().send(userId="me", body={"raw": raw}).execute()
        return {"status": "sent", "message_id": sent.get("id"), "to": args["to"], "subject": args["subject"]}

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="read_sheet",
            description="Read rows from a Google Spreadsheet by ID.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Google Spreadsheet ID"},
                    "range": {"type": "string", "description": "A1 range, e.g. 'Sheet1!A1:E25'"},
                },
                "required": ["path"],
            },
            risk_tier=RiskTier.READ_ONLY,
            handler=read_sheet,
            untrusted_output=True,
        )
    )
    registry.register(
        ToolDefinition(
            name="list_calendar_events",
            description="List upcoming events from primary Google Calendar.",
            parameters_schema={"type": "object", "properties": {}, "required": []},
            risk_tier=RiskTier.READ_ONLY,
            handler=list_calendar_events,
            untrusted_output=True,
        )
    )
    registry.register(
        ToolDefinition(
            name="create_calendar_event",
            description="Create a Google Calendar event.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "start_time": {"type": "string"},
                    "end_time": {"type": "string"},
                    "description": {"type": "string"},
                    "attendees": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["title", "start_time", "end_time"],
            },
            risk_tier=RiskTier.LOCAL_WRITE,
            handler=create_calendar_event,
        )
    )
    registry.register(
        ToolDefinition(
            name="draft_email",
            description="Create a Gmail draft without sending.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "to": {"type": "array", "items": {"type": "string"}},
                    "cc": {"type": "array", "items": {"type": "string"}},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["to", "subject", "body"],
            },
            risk_tier=RiskTier.LOCAL_WRITE,
            handler=draft_email,
        )
    )
    registry.register(
        ToolDefinition(
            name="send_email",
            description="Send an email via Gmail API (ALWAYS requires human approval).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "to": {"type": "array", "items": {"type": "string"}},
                    "cc": {"type": "array", "items": {"type": "string"}},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["to", "subject", "body"],
            },
            risk_tier=RiskTier.EXTERNAL_SEND,
            handler=send_email,
        )
    )
    return registry
