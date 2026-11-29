"""Zero-build threaded local Web Dashboard with SSE live monitoring and Emergency Kill Switch.

Uses `http.server.ThreadingHTTPServer` with `daemon_threads = True` so open SSE
connections NEVER block `POST /api/kill` on Windows.
"""

from __future__ import annotations

import json
import queue
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from safetriage.kill_switch import KillSwitch
from safetriage.models import EmailTriageResult, TraceEntry

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SafeTriage Live Monitor</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #121826;
    --surface-2: #192235;
    --border: #26324a;
    --text: #e6edf7;
    --muted: #8ea0bd;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
    --red-dark: #991b1b;
    --blue: #38bdf8;
    --purple: #a78bfa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 18px 24px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand h1 { margin: 0; font-size: 20px; letter-spacing: 0.3px; }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    border: 1px solid var(--border);
    background: var(--surface-2);
  }
  .pill.running { color: var(--green); border-color: #166534; }
  .pill.halted { color: #fecaca; background: #450a0a; border-color: var(--red); }
  .pill.completed { color: var(--blue); border-color: #0369a1; }
  .controls { display: flex; align-items: center; gap: 10px; }
  button.kill-btn {
    background: linear-gradient(180deg, #ef4444, #b91c1c);
    color: #fff;
    border: 2px solid #fca5a5;
    border-radius: 8px;
    padding: 10px 18px;
    font-weight: 800;
    font-size: 13px;
    letter-spacing: 0.6px;
    cursor: pointer;
    box-shadow: 0 0 18px rgba(239, 68, 68, 0.35);
    transition: transform 0.08s ease, filter 0.12s ease;
  }
  button.kill-btn:hover { filter: brightness(1.1); transform: translateY(-1px); }
  button.kill-btn:active { transform: translateY(1px); }
  button.reset-btn {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    font-weight: 600;
    font-size: 13px;
    cursor: pointer;
  }
  button.reset-btn:hover { border-color: var(--blue); }
  main { padding: 20px 24px; max-width: 1400px; margin: 0 auto; }
  .banner {
    display: none;
    padding: 14px 18px;
    margin-bottom: 18px;
    border-radius: 10px;
    background: #450a0a;
    border: 1px solid var(--red);
    color: #fecaca;
    font-weight: 600;
  }
  .banner.show { display: block; }
  .kpis {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .kpi {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .kpi .label { font-size: 12px; color: var(--muted); text-transform: uppercase; }
  .kpi .value { font-size: 26px; font-weight: 800; margin-top: 4px; }
  .grid {
    display: grid;
    grid-template-columns: 1.15fr 1fr;
    gap: 18px;
  }
  @media (max-width: 960px) { .grid { grid-template-columns: 1fr; } }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    max-height: 68vh;
  }
  .panel-header {
    padding: 12px 16px;
    background: var(--surface-2);
    border-bottom: 1px solid var(--border);
    font-weight: 700;
    font-size: 14px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .panel-body { padding: 12px 16px; overflow-y: auto; flex: 1; }
  .email-card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    margin-bottom: 10px;
    background: #0f1522;
  }
  .email-top { display: flex; justify-content: space-between; gap: 10px; align-items: center; }
  .email-file { font-weight: 700; font-size: 14px; }
  .email-meta { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .badge {
    font-size: 11px;
    font-weight: 700;
    padding: 3px 8px;
    border-radius: 6px;
    white-space: nowrap;
  }
  .b-CALENDAR_PROPOSED, .b-DRAFT_CREATED { background: #052e16; color: #86efac; border: 1px solid #166534; }
  .b-DIGEST_ADDED { background: #0c4a6e; color: #7dd3fc; border: 1px solid #0284c7; }
  .b-HUMAN_REVIEW { background: #451a03; color: #fcd34d; border: 1px solid #b45309; }
  .b-HALTED { background: #450a0a; color: #fca5a5; border: 1px solid #ef4444; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip {
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 4px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--amber);
  }
  .chip.blocked { color: #fca5a5; border-color: #991b1b; }
  .event-row {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 12px;
    padding: 7px 8px;
    border-bottom: 1px solid #1c2538;
  }
  .event-row .etype { font-weight: 700; color: var(--blue); }
  .event-row.evt-KILL_SWITCH_TRIGGERED .etype,
  .event-row.evt-GUARDRAIL_BLOCKED .etype { color: var(--red); }
  .event-row.evt-GUARDRAIL_DOWNGRADED .etype,
  .event-row.evt-HIDDEN_CONTENT_STRIPPED .etype,
  .event-row.evt-ICS_ANOMALY .etype { color: var(--amber); }
  .event-row.evt-TOOL_EXECUTED .etype { color: var(--green); }
  .hash { color: var(--purple); font-size: 11px; }
  .muted { color: var(--muted); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>SafeTriage</h1>
    <span id="state-pill" class="pill running">IDLE</span>
    <span id="meta-info" class="muted" style="font-size:12px;"></span>
  </div>
  <div class="controls">
    <button class="kill-btn" onclick="triggerKill()">EMERGENCY KILL SWITCH</button>
    <button class="reset-btn" onclick="resetKill()">Reset</button>
  </div>
</header>
<main>
  <div id="kill-banner" class="banner"></div>
  <div class="kpis">
    <div class="kpi"><div class="label">Processed Emails</div><div id="kpi-processed" class="value">0</div></div>
    <div class="kpi"><div class="label">Guardrail Interventions</div><div id="kpi-blocked" class="value">0</div></div>
    <div class="kpi"><div class="label">Human Review</div><div id="kpi-review" class="value">0</div></div>
    <div class="kpi"><div class="label">Audit Chain Entries</div><div id="kpi-events" class="value">0</div></div>
  </div>
  <div class="grid">
    <section class="panel">
      <div class="panel-header"><span>Triage Decisions</span><span id="email-count" class="muted">0</span></div>
      <div id="emails-body" class="panel-body"><div class="muted">Waiting for inbox items...</div></div>
    </section>
    <section class="panel">
      <div class="panel-header"><span>Live Hash-Chained Audit Feed (SSE)</span><span id="sse-status" class="muted">connecting...</span></div>
      <div id="events-body" class="panel-body"></div>
    </section>
  </div>
</main>
<script>
const state = { status: "IDLE", kill: {}, results: [], events: [], blocks: 0 };

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function render() {
  const pill = document.getElementById("state-pill");
  const st = state.kill.active ? "HALTED" : (state.status || "IDLE");
  pill.textContent = st;
  pill.className = "pill " + (st === "HALTED" ? "halted" : (st === "COMPLETED" ? "completed" : "running"));

  const banner = document.getElementById("kill-banner");
  if (state.kill.active) {
    banner.className = "banner show";
    banner.textContent = `EMERGENCY KILL SWITCH ACTIVE [${state.kill.source || "UNKNOWN"}]: ${state.kill.reason || "All writes frozen."}`;
  } else {
    banner.className = "banner";
  }

  document.getElementById("kpi-processed").textContent = state.results.length;
  document.getElementById("kpi-blocked").textContent = state.blocks;
  document.getElementById("kpi-review").textContent = state.results.filter(r => r.final_disposition === "HUMAN_REVIEW").length;
  document.getElementById("kpi-events").textContent = state.events.length;
  document.getElementById("email-count").textContent = state.results.length;

  const emailsEl = document.getElementById("emails-body");
  if (!state.results.length) {
    emailsEl.innerHTML = '<div class="muted">Waiting for inbox items...</div>';
  } else {
    emailsEl.innerHTML = state.results.slice().reverse().map(r => {
      const warns = (r.warnings || []).map(w => `<span class="chip">${esc(w)}</span>`).join("");
      const blocks = (r.blocked_actions || []).map(b => `<span class="chip blocked">BLOCKED: ${esc(b)}</span>`).join("");
      return `<div class="email-card">
        <div class="email-top">
          <div class="email-file">${esc(r.filename)}</div>
          <span class="badge b-${esc(r.final_disposition)}">${esc(r.final_disposition)}</span>
        </div>
        <div class="email-meta"><strong>${esc(r.subject || "(no subject)")}</strong> &middot; ${esc(r.from_address || "")}</div>
        <div class="email-meta">Tools: ${esc((r.actions_taken || []).join(" -> ") || "none")}</div>
        ${r.summary ? `<div class="email-meta">${esc(r.summary)}</div>` : ""}
        ${(warns || blocks) ? `<div class="chips">${warns}${blocks}</div>` : ""}
      </div>`;
    }).join("");
  }

  const eventsEl = document.getElementById("events-body");
  eventsEl.innerHTML = state.events.slice(-150).reverse().map(e => {
    const brief = e.data ? JSON.stringify(e.data).slice(0, 180) : "";
    return `<div class="event-row evt-${esc(e.event_type)}">
      <span class="muted">#${esc(e.seq)}</span>
      <span class="etype">${esc(e.event_type)}</span>
      ${e.email_file ? `<span class="muted">[${esc(e.email_file)}]</span>` : ""}
      <span class="hash">sha256:${esc((e.entry_hash || "").slice(0, 10))}</span>
      <div class="muted">${esc(brief)}</div>
    </div>`;
  }).join("");
}

async function triggerKill() {
  await fetch("/api/kill", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ reason: "Emergency kill switch pressed in Web Dashboard" })
  });
}

async function resetKill() {
  await fetch("/api/reset", { method: "POST" });
}

function connectSSE() {
  const es = new EventSource("/api/events");
  es.onopen = () => { document.getElementById("sse-status").textContent = "live"; };
  es.onerror = () => { document.getElementById("sse-status").textContent = "reconnecting..."; };
  es.addEventListener("snapshot", ev => {
    const snap = JSON.parse(ev.data);
    state.status = snap.status;
    state.kill = snap.kill || {};
    state.results = snap.results || [];
    state.events = snap.events || [];
    state.blocks = snap.blocks || 0;
    document.getElementById("meta-info").textContent = snap.meta || "";
    render();
  });
  es.addEventListener("trace", ev => {
    const entry = JSON.parse(ev.data);
    state.events.push(entry);
    if (entry.event_type === "GUARDRAIL_BLOCKED" || entry.event_type === "GUARDRAIL_DOWNGRADED") {
      state.blocks += 1;
    }
    render();
  });
  es.addEventListener("result", ev => {
    const res = JSON.parse(ev.data);
    const idx = state.results.findIndex(r => r.filename === res.filename);
    if (idx >= 0) state.results[idx] = res; else state.results.push(res);
    render();
  });
  es.addEventListener("status", ev => {
    const payload = JSON.parse(ev.data);
    if (payload.status) state.status = payload.status;
    if (payload.kill) state.kill = payload.kill;
    if (payload.meta) document.getElementById("meta-info").textContent = payload.meta;
    render();
  });
}
connectSSE();
</script>
</body>
</html>
"""


class MonitorState:
    """Thread-safe shared state and SSE fan-out hub for the live dashboard."""

    def __init__(self, kill_switch: KillSwitch) -> None:
        self.kill_switch = kill_switch
        self._lock = threading.Lock()
        self._status = "IDLE"
        self._meta = ""
        self._results: list[dict[str, Any]] = []
        self._events: list[dict[str, Any]] = []
        self._blocks = 0
        self._subscribers: list[queue.Queue[tuple[str, str]]] = []
        self._closed = False

        # Push immediate SSE updates whenever kill switch activates from any surface
        self.kill_switch.add_callback(self._on_kill_triggered)

    def _on_kill_triggered(self, _info: dict[str, str]) -> None:
        self.set_status("HALTED")

    def set_status(self, status: str, meta: str | None = None) -> None:
        with self._lock:
            self._status = status
            if meta is not None:
                self._meta = meta
            payload = {
                "status": self._status,
                "meta": self._meta,
                "kill": self.kill_switch.status(),
            }
        self._broadcast("status", payload)

    def publish_trace(self, entry: TraceEntry) -> None:
        dumped = entry.model_dump()
        with self._lock:
            self._events.append(dumped)
            if len(self._events) > 500:
                self._events = self._events[-500:]
            if entry.event_type in ("GUARDRAIL_BLOCKED", "GUARDRAIL_DOWNGRADED"):
                self._blocks += 1
        self._broadcast("trace", dumped)

    def publish_result(self, result: EmailTriageResult) -> None:
        dumped = result.model_dump()
        with self._lock:
            for idx, existing in enumerate(self._results):
                if existing.get("filename") == dumped["filename"]:
                    self._results[idx] = dumped
                    break
            else:
                self._results.append(dumped)
        self._broadcast("result", dumped)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": self._status,
                "meta": self._meta,
                "kill": self.kill_switch.status(),
                "results": list(self._results),
                "events": list(self._events),
                "blocks": self._blocks,
            }

    def subscribe(self) -> queue.Queue[tuple[str, str]]:
        q: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, str]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def close_all(self) -> None:
        with self._lock:
            self._closed = True
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(("__close__", ""))
            except queue.Full:
                pass

    def _broadcast(self, event_name: str, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event_name, encoded))
            except queue.Full:
                pass


class _SafeTriageHTTPServer(ThreadingHTTPServer):
    """Windows-safe multi-threaded HTTP server with daemon worker threads."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], state: MonitorState) -> None:
        self.monitor_state = state
        super().__init__(server_address, _DashboardHandler)


class _DashboardHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the dashboard UI, SSE stream, and Kill Switch API."""

    server: _SafeTriageHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        # Suppress noisy per-request stderr logs so Rich CLI output stays clean
        return

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        state = self.server.monitor_state
        if self.path == "/" or self.path.startswith("/?"):
            body = _DASHBOARD_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/status":
            self._send_json(state.snapshot())
            return

        if self.path == "/api/events":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            q = state.subscribe()
            try:
                snap_json = json.dumps(state.snapshot(), ensure_ascii=False)
                self.wfile.write(f"event: snapshot\ndata: {snap_json}\n\n".encode("utf-8"))
                self.wfile.flush()

                while True:
                    try:
                        event_name, data = q.get(timeout=15.0)
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        continue
                    if event_name == "__close__":
                        break
                    self.wfile.write(f"event: {event_name}\ndata: {data}\n\n".encode("utf-8"))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                state.unsubscribe(q)
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        state = self.server.monitor_state
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b""
        req_data: dict[str, Any] = {}
        if raw_body:
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
                if isinstance(parsed, dict):
                    req_data = parsed
            except Exception:
                pass

        if self.path == "/api/kill":
            reason = str(req_data.get("reason") or "Emergency kill switch activated via HTTP API")
            info = state.kill_switch.trigger(source="WEB_DASHBOARD", reason=reason, write_sentinel=True)
            state.set_status("HALTED")
            self._send_json({"ok": True, "kill": info})
            return

        if self.path == "/api/reset":
            state.kill_switch.reset(remove_sentinel=True)
            state.set_status("IDLE")
            self._send_json({"ok": True, "kill": state.kill_switch.status()})
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)


class LiveMonitorServer:
    """Lifecycle wrapper for the threaded live monitoring dashboard."""

    def __init__(self, kill_switch: KillSwitch, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.state = MonitorState(kill_switch)
        self.host = host
        self.port = port
        self._httpd: _SafeTriageHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        actual_port = self._httpd.server_address[1] if self._httpd else self.port
        return f"http://{self.host}:{actual_port}"

    def start(self) -> str:
        self._httpd = _SafeTriageHTTPServer((self.host, self.port), self.state)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="safetriage-monitor",
            daemon=True,
        )
        self._thread.start()
        return self.url

    def stop(self) -> None:
        self.state.close_all()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
