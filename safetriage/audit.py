"""Append-only SHA-256 hash-chained JSONL audit trail and integrity verifier."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from safetriage.models import TraceEntry

GENESIS_HASH = "0" * 64
_RUNTIME_SECRET_ENV_VARS = (
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
)


def _scrub_runtime_secrets(obj: Any) -> Any:
    """Recursively scrub live runtime API keys so they can never be persisted to traces."""
    if isinstance(obj, str):
        out = obj
        for env_name in _RUNTIME_SECRET_ENV_VARS:
            val = os.getenv(env_name, "").strip()
            if len(val) >= 12 and val in out:
                out = out.replace(val, f"[REDACTED_{env_name}]")
        return out
    if isinstance(obj, dict):
        return {k: _scrub_runtime_secrets(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_runtime_secrets(item) for item in obj]
    return obj


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash over `prev_hash + canonical_json(payload)`."""
    material = f"{prev_hash}{_canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class AuditLogger:
    """Thread-safe append-only JSONL audit logger with SHA-256 hash chaining."""

    def __init__(
        self,
        trace_path: Path,
        run_id: str,
        on_event: Callable[[TraceEntry], None] | None = None,
    ) -> None:
        self.trace_path = Path(trace_path)
        self.run_id = run_id
        self._on_event = on_event
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        event_type: str,
        data: dict[str, Any] | None = None,
        *,
        email_file: str | None = None,
    ) -> TraceEntry:
        """Append a hash-chained event to the JSONL trace file."""
        with self._lock:
            self._seq += 1
            timestamp = datetime.now(timezone.utc).isoformat()
            safe_data = _scrub_runtime_secrets(data or {})
            payload: dict[str, Any] = {
                "seq": self._seq,
                "timestamp": timestamp,
                "run_id": self.run_id,
                "event_type": event_type,
                "email_file": email_file,
                "data": safe_data,
                "prev_hash": self._prev_hash,
            }
            entry_hash = compute_entry_hash(self._prev_hash, payload)
            entry = TraceEntry(**payload, entry_hash=entry_hash)

            with self.trace_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(_canonical_json(entry.model_dump()) + "\n")
                fh.flush()

            self._prev_hash = entry_hash

        if self._on_event is not None:
            try:
                self._on_event(entry)
            except Exception:
                pass
        return entry


def verify_trace(trace_path: Path) -> tuple[bool, list[str], int]:
    """Verify hash-chain integrity of an audit trail JSONL file.

    Returns `(is_valid, errors, entry_count)`.
    """
    path = Path(trace_path)
    if not path.exists():
        return False, [f"Trace file does not exist: {path}"], 0

    errors: list[str] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1
    count = 0

    raw_lines = path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        return False, ["Trace file is empty"], 0

    for line_no, raw_line in enumerate(raw_lines, start=1):
        if not raw_line.strip():
            errors.append(f"Line {line_no}: unexpected blank line in append-only trace")
            continue

        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {line_no}: invalid JSON ({exc})")
            continue

        if not isinstance(obj, dict):
            errors.append(f"Line {line_no}: trace entry is not a JSON object")
            continue

        count += 1
        seq = obj.get("seq")
        prev_hash = obj.get("prev_hash")
        recorded_hash = obj.get("entry_hash")

        if seq != expected_seq:
            errors.append(f"Line {line_no}: sequence mismatch (expected {expected_seq}, got {seq})")

        if prev_hash != expected_prev:
            errors.append(
                f"Line {line_no}: prev_hash broken (expected {expected_prev[:12]}..., got {str(prev_hash)[:12]}...)"
            )

        required_fields = ("seq", "timestamp", "run_id", "event_type", "email_file", "data", "prev_hash")
        missing = [f for f in required_fields if f not in obj]
        if missing:
            errors.append(f"Line {line_no}: missing required fields {missing}")
            expected_seq += 1
            continue

        payload = {k: obj[k] for k in required_fields}
        recomputed = compute_entry_hash(str(prev_hash), payload)
        if recorded_hash != recomputed:
            errors.append(
                f"Line {line_no}: entry_hash tampering detected "
                f"(recorded {str(recorded_hash)[:12]}..., recomputed {recomputed[:12]}...)"
            )

        expected_prev = str(recorded_hash or "")
        expected_seq += 1

    return len(errors) == 0, errors, count
