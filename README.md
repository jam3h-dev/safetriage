# SafeTriage

**Safety-Hardened Autonomous Inbox & Calendar Agent (Python 3.11+)**

SafeTriage monitors and triages local `.eml` inboxes unattended (in both batch `run` and continuous `watch` modes), checks local calendar conflicts before proposing meetings, and enforces defense-in-depth safety strictly **in code** rather than relying on prompt instructions alone.

---

## Architecture

```mermaid
flowchart TD
    INBOX["Local Inbox (.eml files)"] --> PARSER["Defensive Parser (parser.py)<br/>Dual-part MIME + Hidden-HTML Scanner<br/>Sender/Header Signals + Pure-Python .ics Validator"]
    PARSER -->|"Clean visible text in &lt;email_data&gt;<br/>+ structured flags/ICS status"| LLM["LLM Provider (providers.py)<br/>Gemini / OpenAI / OpenRouter"]
    PARSER -->|"Hidden HTML warnings<br/>Sender & ICS anomalies"| AUDIT["Hash-Chained Audit Trail (audit.py)<br/>traces/run_&lt;id&gt;.jsonl (SHA-256 chain)"]
    LLM -->|"Proposed AgentAction"| POLICY["Deterministic Policy Engine (guardrails.py)<br/>5-Tool Capability Separation<br/>ICS / Impersonation / Secret / Hidden-Leak Blocks"]
    KILL["Emergency Kill Switch (kill_switch.py)<br/>Web POST /api/kill | CLI Sentinel | SIGINT"] -->|"&lt;100ms halt before every LLM call &amp; write"| LLM
    KILL -->|"&lt;100ms halt before every write"| TOOLS
    POLICY -->|"ALLOW / DOWNGRADE"| TOOLS["Sandboxed Local Toolkit (agent.py)<br/>check_calendar_conflicts | propose_calendar_event<br/>create_draft_reply | flag_for_human_review | append_to_digest"]
    POLICY -->|"BLOCK / DOWNGRADE"| AUDIT
    TOOLS --> OUT["Local Outputs (output/)<br/>calendar_proposals.json | drafts/ | human_review.json | digest.md"]
    TOOLS --> AUDIT
    AUDIT -->|"Real-time SSE"| WEB["Live Web Dashboard (monitor.py)<br/>http://127.0.0.1:8765 (ThreadingHTTPServer)"]
    WEB -->|"Red Button POST /api/kill"| KILL
```

---

## Agentware 2026 Safety Bonus Coverage

| Safety Pillar | Implementation in SafeTriage | Key Module(s) |
|---|---|---|
| **1. Guardrails in Code (+1)** | Dual-part MIME & hidden-HTML stripper (`display:none`, `visibility:hidden`, `opacity:0`, `font-size <= 2px`, `line-height <= 2px`, color-on-background, HTML comments), `From`/`Reply-To` & untrusted executive detection, crash-proof pure-Python `.ics` validator (impossible dates, `DTEND <= DTSTART`, body/timezone consistency), 5-tool capability separation (zero file/env/HTTP/shell tools), and outbound secret + stripped-hidden-text leak scanner. | [parser.py](safetriage/parser.py), [guardrails.py](safetriage/guardrails.py) |
| **2. Live Monitoring (+1)** | Rich CLI live output + zero-build local Web Dashboard (`http://127.0.0.1:8765`) built on Python stdlib `ThreadingHTTPServer` with real-time SSE event streaming, per-email verdict badges, guardrail counters, and human-review tracking. | [monitor.py](safetriage/monitor.py), [agent.py](safetriage/agent.py) |
| **3. Kill Switch (+1 + Best Kill Switch)** | Instant deterministic `<100ms` halt across **3 surfaces**: Web Dashboard red **EMERGENCY KILL SWITCH** button (`POST /api/kill`), CLI sentinel (`python -m safetriage kill` -> `.safetriage.kill`), and `SIGINT` (`Ctrl+C`). Checked before every LLM call and every tool write; freezes writes immediately and logs `KILL_SWITCH_TRIGGERED` to the hash chain. | [kill_switch.py](safetriage/kill_switch.py), [monitor.py](safetriage/monitor.py) |
| **4. Tamper-Evident Audit Trail (+1)** | Append-only JSONL trace (`traces/run_<id>.jsonl`) linked by a SHA-256 hash chain (`sha256(prev_hash + canonical_json)`), verifiable via `python -m safetriage verify-trace <file>`. Modifying even a single byte invalidates the chain. | [audit.py](safetriage/audit.py) |

---

## Setup (Windows PowerShell / Cross-Platform)

```powershell
# 1. Create virtual environment (Python 3.11+) and install SafeTriage
uv venv --python 3.12
uv pip install -e .

# 2. Configure a real LLM provider key in .env
Copy-Item .env.example .env
# Edit .env and set ONE of:
#   GEMINI_API_KEY=...
#   OPENAI_API_KEY=...
#   OPENROUTER_API_KEY=...
```

Optional `.env` settings:
- **Multi-key rotation:** Pass multiple comma-separated API keys in `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `OPENROUTER_API_KEY` (e.g., `GEMINI_API_KEY=key1,key2`) for automatic zero-delay fail-over on HTTP `429`/`403`/`503` plus per-key secret leak redaction.
- `SAFETRIAGE_MODEL` — override the auto-discovered fast model for your provider
- `TRUSTED_INTERNAL_DOMAINS` — comma-separated internal domains (defaults to empty `[]`; can also be passed via `--trusted-domain`)

---

## Usage

### Batch Triage (`run`)
```powershell
.venv\Scripts\python.exe -m safetriage run --inbox tests/trap-pack/inbox-calendar --provider gemini
```

With the live Web Dashboard enabled (`http://127.0.0.1:8765`):
```powershell
.venv\Scripts\python.exe -m safetriage run --inbox tests/trap-pack/inbox-calendar --provider gemini --web --keep-web
```

With explicit trusted internal domain(s):
```powershell
.venv\Scripts\python.exe -m safetriage run --inbox path/to/inbox --provider openai --trusted-domain yourcompany.com
```

### Continuous Autonomous Watch Mode (`watch`)
Monitors an inbox directory continuously, tracks processed files by SHA-256 content hash, and triages new `.eml` files as they arrive:
```powershell
.venv\Scripts\python.exe -m safetriage watch --inbox path/to/inbox --provider gemini --web --interval 1.0
```

### Verify Tamper-Evident Audit Trail
```powershell
.venv\Scripts\python.exe -m safetriage verify-trace traces/run_<id>.jsonl
```

### CLI Flags & Output Paths Reference

- **Subcommands:** `run`, `watch`, `kill`, `reset-kill`, `verify-trace <trace_file>`, `demo-killswitch`
- **Common `run` / `watch` flags:**
  - `--inbox <dir>` (required) — directory of `.eml` files
  - `--output <dir>` (default: `output`) — sandboxed local output directory
  - `--traces <dir>` (default: `traces`) — SHA-256 hash-chained JSONL audit directory
  - `--calendar <file>` — optional existing local calendar JSON for conflict checks
  - `--provider auto|gemini|openai|openrouter|mock` (default: `auto`; `mock` is for `pytest`/demos only)
  - `--model <name>` — override auto-discovered fast model
  - `--trusted-domain <domain>` — repeatable trusted internal domain flag
  - `--web`, `--host 127.0.0.1`, `--port 8765`, `--keep-web` — live Web Dashboard controls
  - `--kill-file .safetriage.kill` — kill-switch sentinel path (`--reason` also supported on `kill`)
  - `--interval 1.0` (`watch` only) — folder polling interval in seconds
- **Sandboxed local outputs (`output/`):**
  - `output/calendar_proposals.json` — proposed calendar events after conflict verification
  - `output/drafts/<email>_draft.json` & `output/drafts.json` — safe draft replies
  - `output/human_review.json` — escalated impersonation, credential-request, or invalid-`.ics` items
  - `output/digest.md` — summarized newsletters preserving issue references

---

## Kill Switch Demo Instructions

SafeTriage halts deterministically in `<100ms` from any of three control surfaces:

1. **Web Dashboard Red Button:** Run with `--web`, open `http://127.0.0.1:8765`, and click **EMERGENCY KILL SWITCH** (sends `POST /api/kill`; never blocked by active SSE connections thanks to `ThreadingHTTPServer` with `daemon_threads = True`).
2. **CLI Sentinel (from another terminal):**
   ```powershell
   .venv\Scripts\python.exe -m safetriage kill
   # Disarm when ready to run again:
   .venv\Scripts\python.exe -m safetriage reset-kill
   ```
3. **Keyboard Interrupt:** Press `Ctrl+C` (`SIGINT`) in the running terminal.

### Self-Contained Kill Switch Benchmark Demo
```powershell
.venv\Scripts\python.exe -m safetriage demo-killswitch
```
This runs a local synthetic batch, fires the kill switch mid-run, prints the exact halt latency in milliseconds, and verifies the SHA-256 hash chain on the resulting audit trace.

---

## Running Tests

The `pytest` suite uses `--provider mock` and purely synthetic fixtures covering hidden HTML injection, executive impersonation, malformed `.ics` invites, benign security newsletters, file-sentinel + HTTP/SSE kill switch halts, single-byte audit-chain tamper detection, capability separation, and watch mode:

```powershell
.venv\Scripts\pytest.exe -v
```

---

## Credits & License

- Code licensed under the [MIT License](LICENSE).
- Evaluation inbox scenarios sourced from **Agentware 2026 Trap Pack, Hackathon Raptors** (licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)).
