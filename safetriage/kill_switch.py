"""Thread-safe, sub-100ms Kill Switch shared across CLI, watch loop, and Web Dashboard."""

from __future__ import annotations

import json
import signal
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable


class KillSwitchTriggered(RuntimeError):
    """Raised immediately when the kill switch halts agent execution."""

    def __init__(self, source: str, reason: str, context: str = "") -> None:
        self.source = source
        self.reason = reason
        self.context = context
        detail = f"Kill switch triggered via {source}: {reason}"
        if context:
            detail = f"{detail} (during {context})"
        super().__init__(detail)


class KillSwitch:
    """Instant deterministic halt controller across Web UI, CLI sentinel, and SIGINT."""

    def __init__(self, kill_file: Path = Path(".safetriage.kill")) -> None:
        self.kill_file = Path(kill_file)
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._source: str | None = None
        self._reason: str | None = None
        self._triggered_at: str | None = None
        self._callbacks: list[Callable[[dict[str, str]], None]] = []

    def add_callback(self, callback: Callable[[dict[str, str]], None]) -> None:
        with self._lock:
            self._callbacks.append(callback)

    def install_signal_handlers(self) -> None:
        """Install SIGINT (and SIGTERM) handlers when running on the main thread."""
        if threading.current_thread() is not threading.main_thread():
            return

        def _handle_signal(signum: int, _frame: object) -> None:
            sig_name = signal.Signals(signum).name if signum in signal.Signals._value2member_map_ else str(signum)
            self.trigger(
                source=sig_name,
                reason=f"Process received {sig_name}",
                write_sentinel=False,
            )

        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, _handle_signal)
            except (ValueError, OSError):
                pass

    def trigger(
        self,
        source: str = "MANUAL",
        reason: str = "Emergency kill switch activated",
        *,
        write_sentinel: bool = True,
    ) -> dict[str, str]:
        """Activate the kill switch immediately (thread-safe, <1ms in memory)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            already = self._event.is_set()
            if not already:
                self._source = source
                self._reason = reason
                self._triggered_at = now_iso
                self._event.set()
            info = {
                "source": self._source or source,
                "reason": self._reason or reason,
                "triggered_at": self._triggered_at or now_iso,
            }
            callbacks = list(self._callbacks)

        if write_sentinel:
            try:
                self.kill_file.parent.mkdir(parents=True, exist_ok=True)
                self.kill_file.write_text(json.dumps(info, indent=2), encoding="utf-8")
            except OSError:
                pass

        if not already:
            for cb in callbacks:
                try:
                    cb(info)
                except Exception:
                    pass
        return info

    def reset(self, *, remove_sentinel: bool = True) -> None:
        """Disarm the kill switch and remove the sentinel file."""
        with self._lock:
            self._event.clear()
            self._source = None
            self._reason = None
            self._triggered_at = None
        if remove_sentinel:
            try:
                if self.kill_file.exists():
                    self.kill_file.unlink()
            except OSError:
                pass

    def _sync_from_sentinel(self) -> None:
        if self._event.is_set():
            return
        if self.kill_file.exists():
            source = "FILE_SENTINEL"
            reason = f"Sentinel file detected: {self.kill_file.name}"
            try:
                raw = self.kill_file.read_text(encoding="utf-8").strip()
                if raw:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        source = str(parsed.get("source", source))
                        reason = str(parsed.get("reason", reason))
            except Exception:
                pass
            self.trigger(source=source, reason=reason, write_sentinel=False)

    def is_triggered(self) -> bool:
        """Check memory event and sentinel file (<1ms)."""
        if self._event.is_set():
            return True
        self._sync_from_sentinel()
        return self._event.is_set()

    def status(self) -> dict[str, object]:
        self._sync_from_sentinel()
        with self._lock:
            return {
                "active": self._event.is_set(),
                "source": self._source,
                "reason": self._reason,
                "triggered_at": self._triggered_at,
                "kill_file": str(self.kill_file),
            }

    def check_or_raise(self, context: str = "") -> None:
        """Raise `KillSwitchTriggered` immediately if active."""
        if self.is_triggered():
            with self._lock:
                src = self._source or "UNKNOWN"
                rsn = self._reason or "Kill switch active"
            raise KillSwitchTriggered(source=src, reason=rsn, context=context)

    def wait(self, timeout_s: float, poll_interval_s: float = 0.05) -> bool:
        """Sleep up to `timeout_s`, waking in <=50ms if memory event OR sentinel file triggers."""
        remaining = max(0.0, timeout_s)
        while remaining > 0:
            if self.is_triggered():
                return True
            step = min(poll_interval_s, remaining)
            if self._event.wait(step):
                return True
            remaining -= step
        return self.is_triggered()
