"""Hash-chained JSONL audit logger for forensic traceability."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from workspace_ops.models import utc_now_iso
from workspace_ops.security.validators import canonical_json

_GENESIS_HASH = "0" * 64


def _compute_entry_hash(prev_hash: str, record_without_hash: dict[str, Any]) -> str:
    payload = f"{prev_hash}:{canonical_json(record_without_hash)}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class AuditLogger:
    """Appends SHA-256 hash-chained events to a JSONL audit log."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_tail_hash()

    def _read_tail_hash(self) -> str:
        if not self.log_path.exists():
            return _GENESIS_HASH
        lines = [line.strip() for line in self.log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not lines:
            return _GENESIS_HASH
        last_record = json.loads(lines[-1])
        return str(last_record.get("entry_hash", _GENESIS_HASH))

    def log(self, event_type: str, session_id: str, details: dict[str, Any]) -> str:
        """Append a signed/hash-chained event record and return its entry_hash."""
        record = {
            "timestamp": utc_now_iso(),
            "session_id": session_id,
            "event_type": event_type,
            "details": details,
            "prev_hash": self._last_hash,
        }
        entry_hash = _compute_entry_hash(self._last_hash, record)
        record["entry_hash"] = entry_hash
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._last_hash = entry_hash
        return entry_hash


def verify_audit_log(log_path: Path) -> tuple[bool, int, str]:
    """Verify hash-chain integrity across every line of an audit log file."""
    path = Path(log_path)
    if not path.exists():
        return False, 0, f"Audit log not found: {path}"

    prev_hash = _GENESIS_HASH
    count = 0
    for idx, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, count, f"Line {idx}: invalid JSON ({exc})"

        recorded_prev = record.get("prev_hash")
        recorded_hash = record.get("entry_hash")
        if recorded_prev != prev_hash:
            return False, count, f"Line {idx}: prev_hash mismatch (log tampered or truncated)."

        without_hash = {k: v for k, v in record.items() if k != "entry_hash"}
        expected_hash = _compute_entry_hash(prev_hash, without_hash)
        if recorded_hash != expected_hash:
            return False, count, f"Line {idx}: entry_hash mismatch (record modified)."

        prev_hash = expected_hash
        count += 1

    return True, count, f"Verified {count} hash-chained audit record(s) with zero tampering."
