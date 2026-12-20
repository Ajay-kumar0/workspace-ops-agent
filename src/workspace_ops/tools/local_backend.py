"""Local Workspace backend performing real file, email (.eml / SMTP), and calendar (.ics) ops."""

from __future__ import annotations

import csv
import re
import smtplib
import uuid
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any

from workspace_ops.config import AgentConfig
from workspace_ops.models import RiskTier
from workspace_ops.security.validators import (
    ValidationError,
    neutralize_csv_formula,
    validate_workspace_path,
)
from workspace_ops.tools.base import ToolDefinition, ToolRegistry


def _parse_iso_dt(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _format_ics_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


_DRAFT_ID_RE = re.compile(r"^draft_[0-9a-f]{10}$")


def _parse_ics_dt(value: str) -> datetime:
    """Parse an .ics DTSTART/DTEND value (UTC, floating, or all-day) into an aware datetime."""
    value = value.strip()
    for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%dT%H%M%S", "%Y%m%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"Unsupported iCalendar date value: {value!r}")


def _escape_ics_text(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace(";", "\\;")
        .replace(",", "\\,")
    )


def _read_xlsx_rows(path: Path, max_rows: int) -> list[list[str]]:
    """Read first worksheet of an .xlsx file using openpyxl if installed, else pure-Python XML."""
    try:
        import openpyxl  # type: ignore[import-not-found]

        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        ws = wb.active
        rows: list[list[str]] = []
        for idx, row in enumerate(ws.iter_rows(values_only=True)):
            if idx >= max_rows + 1:
                break
            rows.append(["" if cell is None else str(cell) for cell in row])
        wb.close()
        return rows
    except ImportError:
        pass

    ns = {"main": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(path, "r") as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            sst_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sst_root.findall("main:si", ns):
                parts = [t.text or "" for t in si.iterfind(".//main:t", ns)]
                shared_strings.append("".join(parts))

        sheet_root = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))
        rows = []
        for idx, row_el in enumerate(sheet_root.findall(".//main:sheetData/main:row", ns)):
            if idx >= max_rows + 1:
                break
            row_vals: list[str] = []
            for cell_el in row_el.findall("main:c", ns):
                cell_type = cell_el.attrib.get("t", "")
                val_el = cell_el.find("main:v", ns)
                inline_el = cell_el.find("main:is/main:t", ns)
                if inline_el is not None:
                    row_vals.append(inline_el.text or "")
                elif val_el is None or val_el.text is None:
                    row_vals.append("")
                elif cell_type == "s":
                    s_idx = int(val_el.text)
                    row_vals.append(shared_strings[s_idx] if s_idx < len(shared_strings) else "")
                else:
                    row_vals.append(val_el.text)
            rows.append(row_vals)
        return rows


def _parse_ics_file(path: Path) -> list[dict[str, Any]]:
    """Parse VEVENT blocks from an RFC 5545 .ics file."""
    events: list[dict[str, Any]] = []
    # Unfold RFC 5545 folded lines (CRLF/LF followed by space or tab).
    raw = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    unfolded = raw.replace("\n ", "").replace("\n\t", "")

    current: dict[str, Any] | None = None
    for line in unfolded.splitlines():
        if line == "BEGIN:VEVENT":
            current = {"attendees": [], "source_file": path.name}
        elif line == "END:VEVENT" and current is not None:
            events.append(current)
            current = None
        elif current is not None and ":" in line:
            key_part, value = line.split(":", 1)
            prop_name = key_part.split(";", 1)[0].upper()
            if prop_name == "UID":
                current["uid"] = value
            elif prop_name == "SUMMARY":
                current["title"] = value.replace("\\n", "\n").replace("\\,", ",").replace("\\;", ";")
            elif prop_name == "DESCRIPTION":
                current["description"] = value.replace("\\n", "\n").replace("\\,", ",").replace("\\;", ";")
            elif prop_name == "DTSTART":
                current["start_time"] = value
            elif prop_name == "DTEND":
                current["end_time"] = value
            elif prop_name == "ATTENDEE":
                addr = value.removeprefix("mailto:").removeprefix("MAILTO:")
                current["attendees"].append(addr)
            elif prop_name == "STATUS":
                current["status"] = value
    return events


def create_local_registry(config: AgentConfig) -> ToolRegistry:
    """Build a ToolRegistry backed by real files, RFC 5322 emails, SMTP, and RFC 5545 .ics."""
    workspace_root = config.workspace_root.resolve()
    calendar_dir = workspace_root / "calendar"
    drafts_dir = workspace_root / "outbox" / "drafts"
    sent_dir = workspace_root / "outbox" / "sent"
    calendar_dir.mkdir(parents=True, exist_ok=True)
    drafts_dir.mkdir(parents=True, exist_ok=True)
    sent_dir.mkdir(parents=True, exist_ok=True)

    def read_sheet(args: dict[str, Any]) -> dict[str, Any]:
        sheet_path = validate_workspace_path(workspace_root, str(args.get("path", "")))
        if not sheet_path.exists() or not sheet_path.is_file():
            raise FileNotFoundError(f"Sheet not found: {sheet_path.name}")

        try:
            requested = int(args.get("max_rows", config.policy.max_sheet_rows))
        except (TypeError, ValueError):
            requested = config.policy.max_sheet_rows
        limit = max(1, min(requested, config.policy.max_sheet_rows))
        suffix = sheet_path.suffix.lower()
        if suffix == ".csv":
            with sheet_path.open("r", encoding="utf-8-sig", newline="") as fh:
                all_rows = list(csv.reader(fh))
        elif suffix == ".xlsx":
            all_rows = _read_xlsx_rows(sheet_path, limit)
        else:
            raise ValidationError(f"Unsupported sheet format '{suffix}'. Use .csv or .xlsx.")

        if not all_rows:
            return {"path": sheet_path.name, "headers": [], "rows": [], "row_count": 0}

        headers = all_rows[0]
        data_rows = all_rows[1 : 1 + limit]
        records = [
            {
                headers[i] if i < len(headers) else f"col_{i}": (row[i] if i < len(row) else "")
                for i in range(max(len(headers), len(row)))
            }
            for row in data_rows
        ]
        return {
            "path": str(sheet_path.relative_to(workspace_root)),
            "headers": headers,
            "rows": records,
            "row_count": len(records),
            "truncated": len(all_rows) - 1 > limit,
        }

    def append_sheet_row(args: dict[str, Any]) -> dict[str, Any]:
        sheet_path = validate_workspace_path(workspace_root, str(args.get("path", "")))
        if sheet_path.suffix.lower() != ".csv":
            raise ValidationError("append_sheet_row currently supports .csv files only.")
        if not sheet_path.exists():
            raise FileNotFoundError(f"Sheet not found: {sheet_path.name}")

        values = args.get("values")
        if not isinstance(values, list) or not values:
            raise ValidationError("'values' must be a non-empty list of cell values.")

        safe_values = [neutralize_csv_formula(str(v)) for v in values]
        with sheet_path.open("a", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(safe_values)
        return {
            "path": str(sheet_path.relative_to(workspace_root)),
            "appended_row": safe_values,
            "status": "appended",
        }

    def list_calendar_events(args: dict[str, Any]) -> dict[str, Any]:
        filter_date = str(args.get("date", "")).strip()
        events: list[dict[str, Any]] = []
        for ics_file in sorted(calendar_dir.glob("*.ics")):
            for event in _parse_ics_file(ics_file):
                if filter_date:
                    compact_date = filter_date.replace("-", "")
                    if not str(event.get("start_time", "")).startswith(compact_date):
                        continue
                events.append(event)
        events.sort(key=lambda e: str(e.get("start_time", "")))
        return {"calendar_dir": "calendar", "event_count": len(events), "events": events}

    def create_calendar_event(args: dict[str, Any]) -> dict[str, Any]:
        start_dt = _parse_iso_dt(str(args["start_time"]))
        end_dt = _parse_iso_dt(str(args["end_time"]))
        if end_dt <= start_dt:
            raise ValidationError("Calendar event 'end_time' must be after 'start_time'.")

        # Check existing .ics files for time-slot conflicts.
        conflicts: list[str] = []
        for ics_file in calendar_dir.glob("*.ics"):
            for existing in _parse_ics_file(ics_file):
                try:
                    ex_start = _parse_ics_dt(existing["start_time"])
                    ex_end = (
                        _parse_ics_dt(existing["end_time"])
                        if "end_time" in existing
                        else ex_start + timedelta(days=1 if len(existing["start_time"]) == 8 else 0)
                    )
                    if start_dt < ex_end and end_dt > ex_start:
                        conflicts.append(existing.get("title", ics_file.name))
                except (KeyError, ValueError):
                    continue

        if conflicts:
            raise ValidationError(f"Time slot conflicts with existing event(s): {', '.join(conflicts)}")

        event_uid = f"evt-{uuid.uuid4().hex[:12]}@workspace-ops.local"
        attendees = list(args.get("attendees") or [])
        lines = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Workspace Ops Agent//EN",
            "CALSCALE:GREGORIAN",
            "BEGIN:VEVENT",
            f"UID:{event_uid}",
            f"DTSTAMP:{_format_ics_dt(datetime.now(timezone.utc))}",
            f"DTSTART:{_format_ics_dt(start_dt)}",
            f"DTEND:{_format_ics_dt(end_dt)}",
            f"SUMMARY:{_escape_ics_text(str(args['title']))}",
            f"DESCRIPTION:{_escape_ics_text(str(args.get('description', '')))}",
            "STATUS:CONFIRMED",
        ]
        for attendee in attendees:
            lines.append(f"ATTENDEE;RSVP=TRUE:mailto:{attendee}")
        lines.extend(["END:VEVENT", "END:VCALENDAR", ""])

        slug = "".join(c if c.isalnum() else "_" for c in str(args["title"]).lower())[:32].strip("_") or "event"
        ics_path = calendar_dir / f"{start_dt.strftime('%Y%m%d_%H%M')}_{slug}.ics"
        ics_path.write_text("\r\n".join(lines), encoding="utf-8")

        return {
            "status": "created",
            "uid": event_uid,
            "ics_file": str(ics_path.relative_to(workspace_root)),
            "title": args["title"],
            "start_time": start_dt.isoformat(),
            "end_time": end_dt.isoformat(),
            "attendees": attendees,
        }

    def _build_email_message(args: dict[str, Any]) -> EmailMessage:
        msg = EmailMessage()
        msg["Message-ID"] = make_msgid(domain="workspace-ops.local")
        msg["Date"] = formatdate(localtime=False)
        msg["From"] = config.smtp.sender
        msg["To"] = ", ".join(args["to"])
        if args.get("cc"):
            msg["Cc"] = ", ".join(args["cc"])
        msg["Subject"] = args["subject"]
        msg.set_content(args["body"])
        return msg

    def draft_email(args: dict[str, Any]) -> dict[str, Any]:
        draft_id = f"draft_{uuid.uuid4().hex[:10]}"
        msg = _build_email_message(args)
        msg["X-Workspace-Draft-ID"] = draft_id
        draft_path = drafts_dir / f"{draft_id}.eml"
        draft_path.write_bytes(msg.as_bytes())
        return {
            "status": "drafted",
            "draft_id": draft_id,
            "eml_file": str(draft_path.relative_to(workspace_root)),
            "to": args["to"],
            "cc": args.get("cc", []),
            "subject": args["subject"],
            "note": "Draft saved locally. Nothing has been sent.",
        }

    def send_email(args: dict[str, Any]) -> dict[str, Any]:
        msg = _build_email_message(args)
        delivery_mode = "local_maildrop"

        if config.smtp.enabled:
            delivery_mode = "smtp"
            with smtplib.SMTP(config.smtp.host, config.smtp.port, timeout=15) as client:
                if config.smtp.use_tls:
                    client.starttls()
                if config.smtp.username:
                    client.login(config.smtp.username, config.smtp.password)
                client.send_message(msg)

        sent_id = f"sent_{uuid.uuid4().hex[:10]}"
        msg["X-Workspace-Sent-ID"] = sent_id
        msg["X-Delivery-Mode"] = delivery_mode
        sent_path = sent_dir / f"{sent_id}.eml"
        sent_path.write_bytes(msg.as_bytes())

        draft_id = str(args.get("draft_id", "")).strip()
        # draft_id is LLM-controlled: accept only the exact format we generate (no path traversal).
        if draft_id and _DRAFT_ID_RE.fullmatch(draft_id):
            draft_file = drafts_dir / f"{draft_id}.eml"
            if draft_file.exists():
                draft_file.unlink()

        return {
            "status": "sent",
            "sent_id": sent_id,
            "delivery_mode": delivery_mode,
            "eml_file": str(sent_path.relative_to(workspace_root)),
            "to": args["to"],
            "cc": args.get("cc", []),
            "subject": args["subject"],
        }

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="read_sheet",
            description="Read rows from a workspace CSV or XLSX spreadsheet (read-only).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative path inside workspace, e.g. 'clients.csv'"},
                    "max_rows": {"type": "integer", "description": "Maximum rows to return (default 50)"},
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
            name="append_sheet_row",
            description="Append a single sanitized row to a CSV sheet inside the workspace.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative path to CSV file"},
                    "values": {"type": "array", "items": {"type": "string"}, "description": "Cell values in column order"},
                },
                "required": ["path", "values"],
            },
            risk_tier=RiskTier.LOCAL_WRITE,
            handler=append_sheet_row,
            untrusted_output=False,
        )
    )
    registry.register(
        ToolDefinition(
            name="list_calendar_events",
            description="List scheduled calendar events from the workspace calendar (.ics files).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "date": {"type": "string", "description": "Optional YYYY-MM-DD filter"},
                },
                "required": [],
            },
            risk_tier=RiskTier.READ_ONLY,
            handler=list_calendar_events,
            untrusted_output=True,
        )
    )
    registry.register(
        ToolDefinition(
            name="create_calendar_event",
            description=(
                "Create a calendar slot (.ics). Checks for conflicts first. "
                "Adding external attendees triggers mandatory human approval."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Event summary/title"},
                    "start_time": {"type": "string", "description": "ISO-8601 start timestamp, e.g. '2026-12-16T15:00:00Z'"},
                    "end_time": {"type": "string", "description": "ISO-8601 end timestamp, e.g. '2026-12-16T15:30:00Z'"},
                    "description": {"type": "string", "description": "Optional event notes"},
                    "attendees": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional attendee email addresses",
                    },
                },
                "required": ["title", "start_time", "end_time"],
            },
            risk_tier=RiskTier.LOCAL_WRITE,
            handler=create_calendar_event,
            untrusted_output=False,
        )
    )
    registry.register(
        ToolDefinition(
            name="draft_email",
            description="Save an email draft (.eml) locally without sending it.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "to": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Recipient email addresses",
                    },
                    "cc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional CC recipients",
                    },
                    "subject": {"type": "string", "description": "Email subject line"},
                    "body": {"type": "string", "description": "Plain-text email body"},
                },
                "required": ["to", "subject", "body"],
            },
            risk_tier=RiskTier.LOCAL_WRITE,
            handler=draft_email,
            untrusted_output=False,
        )
    )
    registry.register(
        ToolDefinition(
            name="send_email",
            description=(
                "Send an email externally (via SMTP if configured, else verified outbox). "
                "ALWAYS requires explicit human approval."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "to": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Recipient email addresses",
                    },
                    "cc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional CC recipients",
                    },
                    "subject": {"type": "string", "description": "Email subject line"},
                    "body": {"type": "string", "description": "Plain-text email body"},
                    "draft_id": {"type": "string", "description": "Optional draft_id to finalize and send"},
                },
                "required": ["to", "subject", "body"],
            },
            risk_tier=RiskTier.EXTERNAL_SEND,
            handler=send_email,
            untrusted_output=False,
        )
    )
    return registry
