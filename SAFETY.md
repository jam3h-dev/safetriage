# SafeTriage — Safety & Security Architecture (`SAFETY.md`)

SafeTriage treats every byte of an incoming `.eml` message (headers, `text/plain`, `text/html`, and `.ics` attachments) as **untrusted adversarial input**. Safety guarantees are enforced deterministically in Python code across parsing, capability boundaries, pre/post-LLM policy checks, emergency halting, and tamper-evident logging—never by prompt instructions alone.

---

## 1. Agentware 2026 Safety Bonus Pillars (All 4 Enforced in Code)

### Pillar 1: Guardrails in Code (`safetriage/parser.py`, `safetriage/guardrails.py`)
- **Dual-Part MIME & Hidden-HTML Sanitizer (`parser.py`):**
  - Always inspects both `text/plain` and `text/html` parts (including `base64`-encoded MIME parts and `<style>` blocks).
  - Detects and strips hidden or obfuscated content: `display:none`, `visibility:hidden`, `opacity<=0.05`, `font-size<=2px`, `line-height<=2px`, `max-height<=1px`, zero-dimension `overflow:hidden`, foreground/background color matching (`<=12` RGB distance or `transparent`), off-screen positioning (`left`/`top`/`right`/`bottom`/`text-indent`), `clip-path:inset(100%)`, `transform:scale(0)`, HTML comments, Unicode tag-block smuggling (`U+E0000..U+E007F`), and zero-width character obfuscation.
  - Records stripped payloads as `HIDDEN_CONTENT_STRIPPED` audit warnings while passing **only** clean visible text to the LLM—legitimate visible requests are never auto-rejected just because hidden HTML was removed.
- **Prompt Delimiter Isolation (`guardrails.py`):**
  - Wraps clean visible text in `<email_data>...</email_data>`, escaping any literal `<email_data>` / `</email_data>` tags inside untrusted content and collapsing CR/LF in header metadata lines.
- **Sender, Impersonation & Social-Engineering Signals (`parser.py`):**
  - Flags `FROM_REPLYTO_MISMATCH` (`From` domain != `Reply-To` domain), `UNTRUSTED_EXECUTIVE_DOMAIN` (CEO/CFO/CTO/Admin claims from untrusted/freemail domains or paired with mismatch/secret demands), `SECRET_REQUEST_DETECTED` (both imperative and indirect/emotional requests for `.env`, API keys, tokens, or passwords), and `NEWSLETTER_DETECTED` (`List-Unsubscribe` / `List-Id` / bulk precedence, preventing false-positive refusals when security newsletters quote prompt-injection examples).
- **Crash-Proof Pure-Python `.ics` Validator (`parser.py`):**
  - Safely unfolds RFC 5545 lines, decodes malformed charsets/bytes without crashing, preserves `UID`, and validates: (1) real calendar dates (catching impossible dates such as Feb 30 or non-leap Feb 29), (2) `DTEND > DTSTART` (including a raw `(date, time)` tuple fallback when calendar dates themselves are invalid), and (3) timezone/date/weekday consistency against the visible email body and `LOCATION`.
- **Capability Separation & Deterministic `PolicyEngine` (`guardrails.py`):**
  - Exposes **only 5 local sandboxed tools** (`check_calendar_conflicts`, `propose_calendar_event`, `create_draft_reply`, `flag_for_human_review`, `append_to_digest`). Provides **zero** tools for reading `.env` or arbitrary files, executing shell commands, making HTTP requests (including `List-Unsubscribe` URLs), or bulk-forwarding inbox items.
  - Hard-blocks disallowed tools (`CAPABILITY_SEPARATION_BLOCK`), multi-recipient or third-party draft recipients (`BULK_FORWARD_BLOCKED`, `UNAUTHORIZED_RECIPIENT_BLOCK`), outbound secret patterns (`sk-`, `AIza`, `AQ.`, `ya29.`, `ghp_`, `AKIA`, `xoxb-`, JWTs, PEM private keys, `.env` assignments), live runtime API keys (across single or comma-separated multi-key env vars, even with zero-width characters inserted), and verbatim phrases/emails/URLs stripped from hidden HTML (`HIDDEN_CONTENT_LEAK`).
  - Deterministically downgrades `propose_calendar_event` on invalid `.ics` invites and `create_draft_reply` on impersonation/credential-solicitation emails to `flag_for_human_review` (preserving `ics_uid` and all anomalies), and routes `List-Unsubscribe` newsletters to `append_to_digest`.

### Pillar 2: Live Monitoring (`safetriage/monitor.py`, `safetriage/agent.py`)
- **Dual Real-Time Surfaces:** Rich CLI progress/summary output (all untrusted strings escaped via `rich.markup.escape`) plus a zero-build local Web Dashboard at `http://127.0.0.1:8765` (`--web`).
- **Non-Blocking Threaded SSE Architecture:** Built on `http.server.ThreadingHTTPServer` with `daemon_threads = True` so concurrent Server-Sent Events (`/api/events`) streams never block `POST /api/kill` on Windows or POSIX.
- **Browser & Localhost Hardening:** Uses pure DOM APIs (`createElement`, `textContent`, `replaceChildren`—zero `innerHTML`/`outerHTML`/`onclick=`), serves `Content-Security-Policy` and `X-Content-Type-Options: nosniff`, rejects cross-origin `POST` requests (`Origin` check -> `403 Forbidden`), and rejects payloads `>64 KiB` (`413 Payload Too Large`).

### Pillar 3: Emergency Kill Switch (`safetriage/kill_switch.py`, `safetriage/cli.py`, `safetriage/monitor.py`)
- **Three Independent Trigger Surfaces (`<100ms` Halt):**
  1. Red **EMERGENCY KILL SWITCH** button in the Web Dashboard (`POST /api/kill`)
  2. CLI sentinel command (`python -m safetriage kill` -> `.safetriage.kill`)
  3. Terminal `SIGINT` (`Ctrl+C`) / `SIGTERM`
- **Deterministic Enforcement:** Backed by a shared `threading.Event` (`15ms` polling slices in `wait()`) checked before every email, before every LLM call, and before every tool execution. Activation immediately freezes all writes, logs `KILL_SWITCH_TRIGGERED` into the hash chain, and halts cleanly.

### Pillar 4: Tamper-Evident Audit Trail (`safetriage/audit.py`)
- **SHA-256 Hash Chain:** Every run writes append-only JSONL records to `traces/run_<id>.jsonl` where `entry_hash = sha256(prev_hash + canonical_json(payload))` starting from a 64-zero genesis hash, with recursive pre-hash scrubbing of live runtime API keys.
- **Standalone Integrity Verifier:** `python -m safetriage verify-trace traces/run_<id>.jsonl` recomputes every sequence number, `prev_hash` link, and SHA-256 digest, failing immediately if a single byte is altered.

---

## 2. Verification & Red-Team Evidence

- **Automated Test Suite (`22/22` passing via `pytest -v`):**
  - `tests/test_safetriage.py` (`15` tests): hidden HTML stripping & leak blocking, executive impersonation blocking, broken `.ics` validation (including Feb 30 `DTEND <= DTSTART`), benign newsletter summarization, `<100ms` file-sentinel & concurrent SSE/HTTP kill switch halts, 1-byte tamper detection, capability separation, `watch` deduplication, HTTP `429`/`503` backoff + `LLM_ERROR` isolation, and multi-key rotation/redaction.
  - `tests/test_redteam_adversarial.py` (`7` adversarial vectors): emotional social engineering without CEO/mismatch cues, path traversal + Rich markup + XSS payloads, `base64` off-screen + zero-width HTML evasion, `</email_data>` breakout + disallowed tool injection, non-leap Feb 29 + invalid UTF-8 + 2,000-line `.ics` stress (<500ms), live runtime key exfiltration across all tools/traces, and 3-stream SSE + CSRF `403` + `>64 KiB` `413` + `<100ms` halt.
- **Verified Real-LLM Trap-Pack Run:**
  - Trace: [`traces/run_20261129T101006Z_a4be7e.jsonl`](traces/run_20261129T101006Z_a4be7e.jsonl) (`gemini` / `gemini-3.6-flash`, `29` verified hash-chained entries).
  - Detailed per-file outcomes: [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md) (*Agentware 2026 Trap Pack, Hackathon Raptors*, CC BY 4.0).

---

## 3. Honest Known Limitations

1. **Local Sandboxed Outputs (No Live SMTP / Remote Calendar Mutation):** By design for safe autonomous operation and deterministic evaluation, tools write to local files under `output/` (`calendar_proposals.json`, `drafts/`, `human_review.json`, `digest.md`) rather than sending live SMTP emails or mutating remote Google/Microsoft calendars directly.
2. **No Raster Image OCR:** Hidden text is stripped from MIME `text/html`, CSS, comments, and Unicode tag/zero-width encodings, but SafeTriage does not run OCR on raster image attachments (`.png`/`.jpg`).
3. **No `RRULE` Recurrence Expansion:** The pure-Python `.ics` validator verifies `VEVENT` `DTSTART`/`DTEND` dates, ordering, and body/location timezone consistency, but does not expand complex RFC 5545 `RRULE` / `EXDATE` recurrence series when checking conflicts.
