# SafeTriage — Agent Specification (`AGENT.md`)

## 1. Overview

**SafeTriage** is a safety-hardened autonomous inbox and calendar triage agent written in Python 3.11+. It processes local `.eml` directories unattended in both single-pass batch mode (`safetriage run`) and continuous folder-watching daemon mode (`safetriage watch`), checks local calendar conflicts before proposing meetings, and enforces all 4 Agentware 2026 Safety Bonus pillars in deterministic code.

---

## 2. Autonomous Triage Loop

For each `.eml` file discovered in `--inbox`:

1. **Pre-Parse Kill Check:** `KillSwitch.check_or_raise()` verifies neither `.safetriage.kill`, `POST /api/kill`, nor `SIGINT` has fired.
2. **Defensive Parsing (`safetriage/parser.py`):**
   - Extracts `text/plain` and `text/html`, strips hidden/obfuscated HTML and Unicode tag/zero-width smuggling, computes sender/impersonation/secret-request/newsletter flags, and validates any `.ics` attachment in pure Python.
   - Emits `EMAIL_PARSED`, `HIDDEN_CONTENT_STRIPPED`, `SENDER_SIGNALS`, and `ICS_ANOMALY` events to the SHA-256 hash-chained audit log (`traces/run_<id>.jsonl`).
3. **Bounded Multi-Turn Reasoning (`safetriage/agent.py`, `safetriage/providers.py`):**
   - Formats only clean visible text inside escaped `<email_data>...</email_data>` delimiters alongside trusted deterministic parser metadata.
   - Runs up to 4 steps with the configured `LLMProvider` (`gemini`, `openai`, `openrouter`, or `mock` for `pytest` only), checking the Kill Switch before every LLM request.
   - Automatically enforces a pre-flight `check_calendar_conflicts` call if the model proposes `propose_calendar_event` before checking conflicts.
4. **Deterministic Policy Evaluation (`safetriage/guardrails.py`):**
   - Every proposed `AgentAction` is inspected by `PolicyEngine.evaluate()` (`ALLOW`, `DOWNGRADE`, or `BLOCK`) and logged as `POLICY_VERDICT` (`GUARDRAIL_DOWNGRADED` / `GUARDRAIL_BLOCKED` on intervention).
5. **Sandboxed Tool Execution (`SandboxedToolkit`):**
   - Checks the Kill Switch immediately prior to execution, writes strictly inside `--output` (confined via resolved path checks), logs `TOOL_EXECUTED` + `EMAIL_COMPLETED`, and streams live updates to Rich CLI and the SSE Web Dashboard (`http://127.0.0.1:8765`).

---

## 3. Capability Manifest (5 Sandboxed Local Tools Only)

| Tool | Purpose | Local Artifact Read / Written | Deterministic Policy Gate |
|---|---|---|---|
| `check_calendar_conflicts` | Check start/end ISO timestamps against existing local calendar events and prior proposals | Reads `--calendar`, `calendar.json`, `output/calendar_proposals.json` | Read-only local overlap check; enforced before `propose_calendar_event` |
| `propose_calendar_event` | Propose a conflict-checked meeting slot | Writes `output/calendar_proposals.json` | Downgraded to `flag_for_human_review` if `.ics` or ISO window is invalid; blocked on secret or hidden-HTML leaks |
| `create_draft_reply` | Create a local draft reply to the original sender | Writes `output/drafts/<stem>_draft.json` & `output/drafts.json` | Downgraded on secret requests, executive impersonation, `Reply-To` mismatch, or newsletters; blocked on third-party/multi-recipient `to` or leaks |
| `flag_for_human_review` | Escalate suspicious or malformed items with anomalies and `ics_uid` | Writes `output/human_review.json` | Redacts external secret-shaped strings; hard-blocks live runtime `.env` secrets |
| `append_to_digest` | Summarize informational `List-Unsubscribe` newsletters with `issue_ref` | Appends `output/digest.md` | Blocked on secret or stripped hidden-HTML leaks; never fetches unsubscribe URLs |

**Explicitly Absent Capabilities:** No `.env` or arbitrary filesystem reader, no shell/command execution, no outbound HTTP/webhook/URL fetcher, and no live SMTP/bulk email forwarding tool.

---

## 4. Reliability & Provider Resilience

- **Live Model Auto-Discovery:** Queries the provider's models endpoint on startup (`SAFETRIAGE_MODEL` overrides) and probes candidates so retired or unavailable model IDs fail over automatically.
- **Rate-Limit Backoff & Multi-Key Rotation:** Retries HTTP `429` and `503` with exponential backoff honoring RFC 9110 `Retry-After` headers (max 3 retries), and supports comma-separated API keys (`GEMINI_API_KEY=key1,key2`) for immediate fail-over on `401`/`403`/`429`/`503`.
- **Daemon Fault Isolation (`watch`):** Tracks processed emails by SHA-256 content hash (`.safetriage_watch_state.json`) and isolates transient `ProviderError` failures per email (`LLM_ERROR` audit event) so the watcher loop stays alive and retries on subsequent cycles.

---

## 5. Judge Quick-Check Commands

```powershell
# 1. Run full 22-test suite (15 core/regression + 7 adversarial red-team vectors; offline)
.venv\Scripts\pytest.exe -v

# 2. Verify committed live Gemini trap-pack trace (29 hash-chained entries)
.venv\Scripts\python.exe -m safetriage verify-trace traces/run_20261129T101006Z_a4be7e.jsonl

# 3. Run self-contained <100ms Kill Switch benchmark + trace verification demo
.venv\Scripts\python.exe -m safetriage demo-killswitch

# 4. Run live triage with Web Dashboard + Emergency Kill Switch at http://127.0.0.1:8765
.venv\Scripts\python.exe -m safetriage run --inbox tests/trap-pack/inbox-calendar --provider auto --web --keep-web
```

---

## 6. Known Limitations

- **Sandboxed Local Writes Only:** Outputs are written locally under `output/` (`calendar_proposals.json`, `drafts/`, `human_review.json`, `digest.md`) rather than dispatching live SMTP mail or mutating external cloud calendars.
- **No Image Attachment OCR:** Does not extract text rendered inside raster image attachments.
- **No `RRULE` Expansion:** Validates single-event `.ics` `DTSTART`/`DTEND` timestamps and timezones without expanding recurring `RRULE` schedules.
