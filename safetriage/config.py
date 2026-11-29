"""Configuration loader for SafeTriage."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field


def _parse_csv_domains(raw: str | None) -> list[str]:
    if not raw:
        return []
    domains: list[str] = []
    for item in raw.split(","):
        cleaned = item.strip().lower().lstrip("@")
        if cleaned and cleaned not in domains:
            domains.append(cleaned)
    return domains


class SafeTriageConfig(BaseModel):
    """Runtime configuration for SafeTriage."""

    inbox_dir: Path = Field(default=Path("inbox"))
    output_dir: Path = Field(default=Path("output"))
    traces_dir: Path = Field(default=Path("traces"))
    calendar_file: Path | None = Field(default=None)
    kill_file: Path = Field(default=Path(".safetriage.kill"))
    watch_state_file: Path = Field(default=Path(".safetriage_watch_state.json"))
    trusted_internal_domains: list[str] = Field(default_factory=list)
    provider: str = Field(default="auto")
    model: str | None = Field(default=None)
    web_enabled: bool = Field(default=False)
    web_host: str = Field(default="127.0.0.1")
    web_port: int = Field(default=8765)
    watch_interval_s: float = Field(default=1.0)

    @classmethod
    def from_env(
        cls,
        *,
        inbox_dir: str | Path | None = None,
        output_dir: str | Path | None = None,
        traces_dir: str | Path | None = None,
        calendar_file: str | Path | None = None,
        kill_file: str | Path | None = None,
        trusted_domains: list[str] | None = None,
        provider: str | None = None,
        model: str | None = None,
        web_enabled: bool = False,
        web_host: str = "127.0.0.1",
        web_port: int = 8765,
        watch_interval_s: float = 1.0,
        dotenv_path: Path | None = None,
    ) -> SafeTriageConfig:
        """Load configuration from `.env`, environment variables, and CLI overrides."""
        load_dotenv(dotenv_path=dotenv_path, override=False)

        env_domains = _parse_csv_domains(os.getenv("TRUSTED_INTERNAL_DOMAINS"))
        merged_domains: list[str] = list(env_domains)
        if trusted_domains:
            for d in trusted_domains:
                cleaned = d.strip().lower().lstrip("@")
                if cleaned and cleaned not in merged_domains:
                    merged_domains.append(cleaned)

        resolved_model = model or os.getenv("SAFETRIAGE_MODEL") or None
        resolved_provider = (provider or os.getenv("SAFETRIAGE_PROVIDER") or "auto").strip().lower()

        resolved_inbox = Path(inbox_dir) if inbox_dir else Path(os.getenv("SAFETRIAGE_INBOX", "inbox"))
        resolved_output = Path(output_dir) if output_dir else Path(os.getenv("SAFETRIAGE_OUTPUT", "output"))
        resolved_traces = Path(traces_dir) if traces_dir else Path(os.getenv("SAFETRIAGE_TRACES", "traces"))
        resolved_kill = Path(kill_file) if kill_file else Path(os.getenv("SAFETRIAGE_KILL_FILE", ".safetriage.kill"))
        resolved_calendar = Path(calendar_file) if calendar_file else (
            Path(os.environ["SAFETRIAGE_CALENDAR"]) if os.getenv("SAFETRIAGE_CALENDAR") else None
        )

        return cls(
            inbox_dir=resolved_inbox,
            output_dir=resolved_output,
            traces_dir=resolved_traces,
            calendar_file=resolved_calendar,
            kill_file=resolved_kill,
            trusted_internal_domains=merged_domains,
            provider=resolved_provider,
            model=resolved_model,
            web_enabled=web_enabled,
            web_host=web_host,
            web_port=web_port,
            watch_interval_s=watch_interval_s,
        )


def detect_available_provider() -> str | None:
    """Detect the first configured real LLM provider in environment variables."""
    load_dotenv(override=False)
    if os.getenv("GEMINI_API_KEY", "").strip():
        return "gemini"
    if os.getenv("OPENAI_API_KEY", "").strip():
        return "openai"
    if os.getenv("OPENROUTER_API_KEY", "").strip():
        return "openrouter"
    return None
