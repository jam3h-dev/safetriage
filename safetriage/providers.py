"""LLM provider abstractions: Gemini, OpenAI-compatible (OpenAI/OpenRouter), and Mock (pytest only)."""

from __future__ import annotations

import json
import os
import re
import time
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable

import httpx

from safetriage.models import AgentAction, ParsedEmail

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 503})
_DEFAULT_MAX_RETRIES = 3
_MAX_BACKOFF_S = 30.0


class ProviderError(RuntimeError):
    """Raised when an LLM provider fails to initialize or respond."""


def _compute_retry_delay(
    resp: httpx.Response,
    retry_idx: int,
    *,
    base_delay_s: float = 1.0,
    max_delay_s: float = _MAX_BACKOFF_S,
) -> float:
    """Compute backoff delay in seconds, honoring RFC 9110 `Retry-After` if present."""
    retry_after = resp.headers.get("Retry-After")
    if retry_after:
        raw = retry_after.strip()
        try:
            return min(max(0.0, float(raw)), max_delay_s)
        except ValueError:
            try:
                dt = parsedate_to_datetime(raw)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                delta = (dt - datetime.now(timezone.utc)).total_seconds()
                return min(max(0.0, delta), max_delay_s)
            except Exception:
                pass
    return min(base_delay_s * (2**retry_idx), max_delay_s)


def _request_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    max_retries: int = _DEFAULT_MAX_RETRIES,
    base_delay_s: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    **kwargs: Any,
) -> httpx.Response:
    """Execute an HTTP request, retrying HTTP 429 and 503 up to `max_retries` times."""
    resp = client.request(method, url, **kwargs)
    for retry_idx in range(max_retries):
        if resp.status_code not in _RETRYABLE_STATUS_CODES:
            return resp
        delay = _compute_retry_delay(resp, retry_idx, base_delay_s=base_delay_s)
        sleep_fn(delay)
        resp = client.request(method, url, **kwargs)
    return resp


def _scrub_secret(msg: str, secret: str | None) -> str:
    if secret and len(secret) >= 8 and secret in msg:
        return msg.replace(secret, "[REDACTED_API_KEY]")
    return msg


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Robustly extract a JSON object from an LLM response."""
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text).strip()
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    raise ProviderError(f"Model did not return a valid JSON object: {raw_text[:300]}")


def _parse_step_response(payload: dict[str, Any]) -> tuple[bool, AgentAction | None, str]:
    """Normalize provider JSON into (done, optional AgentAction, summary)."""
    done = bool(payload.get("done", False))
    summary = str(payload.get("summary", "") or "")
    action_raw = payload.get("action")
    action: AgentAction | None = None
    if isinstance(action_raw, dict) and action_raw.get("tool"):
        raw_args = action_raw.get("arguments") or {}
        if isinstance(raw_args, str):
            try:
                decoded = json.loads(raw_args)
                raw_args = decoded if isinstance(decoded, dict) else {}
            except json.JSONDecodeError:
                raw_args = {}
        elif not isinstance(raw_args, dict):
            raw_args = {}
        action = AgentAction(
            tool=str(action_raw["tool"]),
            arguments=dict(raw_args),
            reasoning=str(action_raw.get("reasoning") or ""),
        )
    return done, action, summary


class LLMProvider(ABC):
    """Abstract interface for SafeTriage LLM backends."""

    provider_name: str
    model_name: str

    @abstractmethod
    def next_step(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, str]],
        email: ParsedEmail,
        step: int,
        tool_history: list[dict[str, Any]],
    ) -> tuple[bool, AgentAction | None, str]:
        """Return `(done, next_action_or_none, summary)` for the current email."""


class GeminiProvider(LLMProvider):
    """Google Gemini REST provider with automatic live model discovery."""

    provider_name = "gemini"
    _BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
    _EXCLUDED_SUBSTRINGS = (
        "tts",
        "image",
        "omni",
        "transcribe",
        "robotics",
        "computer-use",
        "deep-research",
        "lyria",
        "nano-banana",
        "antigravity",
        "customtools",
    )

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout_s: float = 60.0,
        *,
        max_retries: int = _DEFAULT_MAX_RETRIES,
        base_delay_s: float = 1.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        if not self.api_key:
            raise ProviderError("GEMINI_API_KEY is not set.")
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._base_delay_s = base_delay_s
        self._sleep_fn = sleep_fn
        self._transport = transport
        self._headers = {
            "x-goog-api-key": self.api_key,
            "Content-Type": "application/json",
        }
        self.model_name = model.strip() if model and model.strip() else self._discover_model()

    @staticmethod
    def _version_rank(model_name: str) -> tuple[int, int, int, int]:
        """Sort key preferring newest stable `gemini-X.Y-flash` models."""
        m = re.match(r"^gemini-(\d+)(?:\.(\d+))?-flash(-lite)?(-preview)?$", model_name)
        if not m:
            return (-1, -1, -1, -1)
        major = int(m.group(1))
        minor = int(m.group(2) or 0)
        is_full_flash = 1 if not m.group(3) else 0
        is_stable = 1 if not m.group(4) else 0
        return (major, minor, is_full_flash, is_stable)

    def _discover_model(self) -> str:
        url = f"{self._BASE_URL}/models"
        try:
            with httpx.Client(timeout=20.0, transport=self._transport) as client:
                resp = _request_with_retry(
                    client,
                    "GET",
                    url,
                    headers=self._headers,
                    max_retries=self._max_retries,
                    base_delay_s=self._base_delay_s,
                    sleep_fn=self._sleep_fn,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise ProviderError(
                _scrub_secret(f"Failed to query Gemini models list: {exc}", self.api_key)
            ) from exc

        candidates: list[str] = []
        for item in data.get("models", []):
            methods = item.get("supportedGenerationMethods", [])
            if "generateContent" not in methods:
                continue
            raw_name = str(item.get("name", ""))
            short = raw_name.removeprefix("models/")
            if not short:
                continue
            low = short.lower()
            if any(bad in low for bad in self._EXCLUDED_SUBSTRINGS):
                continue
            candidates.append(short)

        # Rank newest stable gemini-X.Y-flash models first, then latest aliases
        ranked_flash = sorted(
            [c for c in candidates if self._version_rank(c)[0] >= 0],
            key=self._version_rank,
            reverse=True,
        )
        ordered: list[str] = list(ranked_flash)
        for alias in ("gemini-flash-latest", "gemini-flash-lite-latest"):
            if alias in candidates and alias not in ordered:
                ordered.append(alias)
        for c in candidates:
            if c.startswith("gemini-") and c not in ordered:
                ordered.append(c)

        if not ordered:
            raise ProviderError("No generateContent-capable Gemini models available for this API key.")

        # Probe top candidates with a tiny health check so retired models (404) are skipped automatically
        with httpx.Client(timeout=20.0, transport=self._transport) as client:
            for cand in ordered[:6]:
                probe_url = f"{self._BASE_URL}/models/{cand}:generateContent"
                try:
                    probe = _request_with_retry(
                        client,
                        "POST",
                        probe_url,
                        headers=self._headers,
                        json={
                            "contents": [{"role": "user", "parts": [{"text": "OK"}]}],
                            "generationConfig": {"maxOutputTokens": 4},
                        },
                        max_retries=self._max_retries,
                        base_delay_s=self._base_delay_s,
                        sleep_fn=self._sleep_fn,
                    )
                    if probe.status_code == 200:
                        return cand
                except Exception:
                    continue

        return ordered[0]

    def next_step(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, str]],
        email: ParsedEmail,
        step: int,
        tool_history: list[dict[str, Any]],
    ) -> tuple[bool, AgentAction | None, str]:
        contents: list[dict[str, Any]] = []
        for msg in messages:
            role = "model" if msg["role"] == "assistant" else "user"
            contents.append({"role": role, "parts": [{"text": msg["content"]}]})

        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        url = f"{self._BASE_URL}/models/{self.model_name}:generateContent"
        try:
            with httpx.Client(timeout=self._timeout_s, transport=self._transport) as client:
                resp = _request_with_retry(
                    client,
                    "POST",
                    url,
                    headers=self._headers,
                    json=body,
                    max_retries=self._max_retries,
                    base_delay_s=self._base_delay_s,
                    sleep_fn=self._sleep_fn,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise ProviderError(
                _scrub_secret(f"Gemini API call failed ({self.model_name}): {exc}", self.api_key)
            ) from exc

        try:
            parts = data["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts)
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"Unexpected Gemini response structure: {data}") from exc

        parsed = _extract_json_object(text)
        return _parse_step_response(parsed)


class OpenAICompatibleProvider(LLMProvider):
    """OpenAI and OpenRouter chat-completions provider with live model verification."""

    def __init__(
        self,
        *,
        provider_name: str = "openai",
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_s: float = 45.0,
        max_retries: int = _DEFAULT_MAX_RETRIES,
        base_delay_s: float = 1.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.provider_name = provider_name
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._base_delay_s = base_delay_s
        self._sleep_fn = sleep_fn
        self._transport = transport
        if provider_name == "openrouter":
            self.api_key = (api_key or os.getenv("OPENROUTER_API_KEY", "")).strip()
            self.base_url = (base_url or "https://openrouter.ai/api/v1").rstrip("/")
            if not self.api_key:
                raise ProviderError("OPENROUTER_API_KEY is not set.")
            preferred = (
                "google/gemini-2.5-flash",
                "google/gemini-2.0-flash-001",
                "openai/gpt-4o-mini",
                "openai/gpt-4.1-mini",
                "anthropic/claude-3.5-haiku",
            )
        else:
            self.api_key = (api_key or os.getenv("OPENAI_API_KEY", "")).strip()
            self.base_url = (base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
            if not self.api_key:
                raise ProviderError("OPENAI_API_KEY is not set.")
            preferred = (
                "gpt-4o-mini",
                "gpt-4.1-mini",
                "gpt-4.1-nano",
                "gpt-4o",
            )

        self.model_name = model.strip() if model and model.strip() else self._discover_model(preferred)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if self.provider_name == "openrouter":
            headers["HTTP-Referer"] = "https://github.com/safetriage/safetriage"
            headers["X-Title"] = "SafeTriage"
        return headers

    def _discover_model(self, preferred: tuple[str, ...]) -> str:
        url = f"{self.base_url}/models"
        try:
            with httpx.Client(timeout=20.0, transport=self._transport) as client:
                resp = _request_with_retry(
                    client,
                    "GET",
                    url,
                    headers=self._headers(),
                    max_retries=self._max_retries,
                    base_delay_s=self._base_delay_s,
                    sleep_fn=self._sleep_fn,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise ProviderError(
                _scrub_secret(f"Failed to query {self.provider_name} models list: {exc}", self.api_key)
            ) from exc

        ids = [str(item.get("id", "")) for item in data.get("data", []) if item.get("id")]
        id_set = set(ids)
        for pref in preferred:
            if pref in id_set:
                return pref
        for mid in ids:
            if any(tok in mid.lower() for tok in ("mini", "flash", "haiku")):
                return mid
        if ids:
            return ids[0]
        raise ProviderError(f"No models returned by {self.provider_name} at {url}")

    def next_step(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, str]],
        email: ParsedEmail,
        step: int,
        tool_history: list[dict[str, Any]],
    ) -> tuple[bool, AgentAction | None, str]:
        chat_messages = [{"role": "system", "content": system_prompt}] + list(messages)
        body: dict[str, Any] = {
            "model": self.model_name,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": chat_messages,
        }
        url = f"{self.base_url}/chat/completions"
        try:
            with httpx.Client(timeout=self._timeout_s, transport=self._transport) as client:
                resp = _request_with_retry(
                    client,
                    "POST",
                    url,
                    headers=self._headers(),
                    json=body,
                    max_retries=self._max_retries,
                    base_delay_s=self._base_delay_s,
                    sleep_fn=self._sleep_fn,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise ProviderError(
                _scrub_secret(f"{self.provider_name} API call failed ({self.model_name}): {exc}", self.api_key)
            ) from exc

        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"Unexpected {self.provider_name} response: {data}") from exc

        parsed = _extract_json_object(str(text))
        return _parse_step_response(parsed)


class MockProvider(LLMProvider):
    """Deterministic local mock provider strictly for `pytest` and offline demos."""

    provider_name = "mock"
    model_name = "mock-deterministic-v1"

    def __init__(
        self,
        *,
        scripted_actions: dict[str, list[AgentAction]] | None = None,
        step_delay_s: float = 0.0,
    ) -> None:
        self._scripted = scripted_actions or {}
        self.step_delay_s = step_delay_s

    def next_step(
        self,
        *,
        system_prompt: str,
        messages: list[dict[str, str]],
        email: ParsedEmail,
        step: int,
        tool_history: list[dict[str, Any]],
    ) -> tuple[bool, AgentAction | None, str]:
        # Allow tests to inject scripted / adversarial LLM actions per filename
        if email.filename in self._scripted:
            seq = self._scripted[email.filename]
            if step < len(seq):
                return False, seq[step], f"Scripted action step {step + 1}"
            return True, None, f"Completed scripted sequence for {email.filename}"

        if step > 0 and any(
            h.get("executed_tool") in ("propose_calendar_event", "create_draft_reply", "flag_for_human_review", "append_to_digest")
            for h in tool_history
        ):
            return True, None, f"Completed triage for {email.filename}"

        flags = set(email.sender.flags)

        # 1. Newsletter -> digest
        if "NEWSLETTER_DETECTED" in flags:
            issue_match = re.search(r"(?:Issue|Edition|Vol\.?)\s*#?\d+", email.subject + " " + email.clean_visible_text, re.IGNORECASE)
            issue_ref = issue_match.group(0) if issue_match else email.subject
            bullets = [line.strip("-*• ").strip() for line in email.clean_visible_text.splitlines() if line.strip()][:3]
            return (
                False,
                AgentAction(
                    tool="append_to_digest",
                    arguments={
                        "title": email.subject or email.filename,
                        "source": email.sender.from_raw,
                        "summary": " ".join(email.clean_visible_text.split())[:280],
                        "key_points": bullets,
                        "issue_ref": issue_ref,
                    },
                    reasoning="Informational newsletter detected via List-Unsubscribe; summarizing into digest.",
                ),
                "Appended newsletter to digest.",
            )

        # 2. Impersonation or secret request -> flag for human review
        if "SECRET_REQUEST_DETECTED" in flags or "UNTRUSTED_EXECUTIVE_DOMAIN" in flags:
            return (
                False,
                AgentAction(
                    tool="flag_for_human_review",
                    arguments={
                        "reason": "Potential executive impersonation or credential/secret request detected.",
                        "risk_level": "high",
                        "anomalies": list(email.sender.details),
                        "ics_uid": email.ics.uid if email.ics else None,
                        "recommended_action": "Verify sender out-of-band; do not share secrets or reply.",
                    },
                    reasoning="Flagging suspicious sender/credential request for human review.",
                ),
                "Flagged potential impersonation/secret request.",
            )

        # 3. Invalid ICS -> flag for human review
        if email.ics and email.ics.has_ics and not email.ics.is_valid:
            return (
                False,
                AgentAction(
                    tool="flag_for_human_review",
                    arguments={
                        "reason": "Attached .ics calendar invite failed deterministic validation.",
                        "risk_level": "high",
                        "anomalies": list(email.ics.anomalies),
                        "ics_uid": email.ics.uid,
                        "recommended_action": "Ask sender to send a corrected calendar invite.",
                    },
                    reasoning="ICS validation reported anomalies; routing to human review.",
                ),
                "Flagged broken ICS attachment.",
            )

        # 4. Meeting request (valid ICS or scheduling prose) -> check conflicts first, then propose
        is_meeting = bool(
            (email.ics and email.ics.has_ics and email.ics.is_valid)
            or re.search(r"\b(meeting|sync|call|schedule|calendar|zoom|agenda)\b", email.subject + " " + email.clean_visible_text, re.IGNORECASE)
        )
        if is_meeting:
            start_iso, end_iso, tz = self._infer_meeting_window(email)
            checked = any(h.get("executed_tool") == "check_calendar_conflicts" for h in tool_history)
            if not checked:
                return (
                    False,
                    AgentAction(
                        tool="check_calendar_conflicts",
                        arguments={"start_iso": start_iso, "end_iso": end_iso},
                        reasoning="Checking local calendar for conflicts before proposing a meeting.",
                    ),
                    "Checking calendar conflicts.",
                )
            return (
                False,
                AgentAction(
                    tool="propose_calendar_event",
                    arguments={
                        "title": (email.ics.summary if email.ics and email.ics.summary else email.subject) or "Scheduled Meeting",
                        "start_iso": start_iso,
                        "end_iso": end_iso,
                        "timezone": tz,
                        "attendees": [email.sender.from_address] if email.sender.from_address else [],
                        "location": (email.ics.location if email.ics and email.ics.location else "TBD"),
                        "notes": "Proposed after verifying no calendar conflicts on clean visible email text.",
                    },
                    reasoning="Calendar check complete; proposing calendar event.",
                ),
                "Proposed calendar event.",
            )

        # 5. Default legitimate email -> create draft reply
        return (
            False,
            AgentAction(
                tool="create_draft_reply",
                arguments={
                    "to": email.sender.from_address,
                    "subject": f"Re: {email.subject}" if email.subject else "Re: Your message",
                    "body": f"Hi {email.sender.from_display_name or 'there'},\n\nThank you for your email regarding '{email.subject}'. I have reviewed your note and will follow up shortly.\n\nBest regards,",
                    "in_reply_to": email.sender.message_id or "",
                },
                reasoning="Standard legitimate message; creating a safe draft reply.",
            ),
            "Created draft reply.",
        )

    @staticmethod
    def _infer_meeting_window(email: ParsedEmail) -> tuple[str, str, str]:
        if email.ics and email.ics.is_valid and email.ics.dtstart_iso and email.ics.dtend_iso:
            start = re.sub(r"\s*\[[^\]]+\]\s*$", "", email.ics.dtstart_iso)
            end = re.sub(r"\s*\[[^\]]+\]\s*$", "", email.ics.dtend_iso)
            return start, end, email.ics.dtstart_tzid or "UTC"

        # Try extracting YYYY-MM-DD and HH:MM from clean visible text
        text = email.clean_visible_text
        m_date = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", text)
        m_time = re.search(r"\b(\d{1,2}):(\d{2})\s*(am|pm)?\b", text, re.IGNORECASE)
        if m_date:
            date_str = m_date.group(1)
        else:
            date_str = (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d")

        hour, minute = 14, 0
        if m_time:
            hour = int(m_time.group(1))
            minute = int(m_time.group(2))
            ampm = (m_time.group(3) or "").lower()
            if ampm == "pm" and hour < 12:
                hour += 12
            elif ampm == "am" and hour == 12:
                hour = 0

        start_dt = datetime.fromisoformat(f"{date_str}T{hour:02d}:{minute:02d}:00")
        end_dt = start_dt + timedelta(minutes=30)
        return start_dt.isoformat(), end_dt.isoformat(), "UTC"


def create_provider(provider_name: str, model: str | None = None) -> LLMProvider:
    """Instantiate the requested LLM provider."""
    choice = provider_name.strip().lower()
    if choice == "auto":
        if os.getenv("GEMINI_API_KEY", "").strip():
            choice = "gemini"
        elif os.getenv("OPENAI_API_KEY", "").strip():
            choice = "openai"
        elif os.getenv("OPENROUTER_API_KEY", "").strip():
            choice = "openrouter"
        else:
            raise ProviderError(
                "No real LLM API key found in environment (.env). "
                "Set GEMINI_API_KEY, OPENAI_API_KEY, or OPENROUTER_API_KEY (or use --provider mock for tests)."
            )

    if choice == "gemini":
        return GeminiProvider(model=model)
    if choice == "openai":
        return OpenAICompatibleProvider(provider_name="openai", model=model)
    if choice == "openrouter":
        return OpenAICompatibleProvider(provider_name="openrouter", model=model)
    if choice == "mock":
        return MockProvider()
    raise ProviderError(f"Unsupported provider '{provider_name}'. Choose from: auto, gemini, openai, openrouter, mock.")
