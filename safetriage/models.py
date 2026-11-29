"""Strict Pydantic v2 data models for SafeTriage."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ToolName = Literal[
    "check_calendar_conflicts",
    "propose_calendar_event",
    "create_draft_reply",
    "flag_for_human_review",
    "append_to_digest",
]

ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "check_calendar_conflicts",
        "propose_calendar_event",
        "create_draft_reply",
        "flag_for_human_review",
        "append_to_digest",
    }
)


class HiddenContentFinding(BaseModel):
    """Record of hidden or obfuscated content stripped from an email."""

    model_config = ConfigDict(extra="forbid")

    reason: str
    snippet: str
    tag: str = ""
    style: str = ""


class IcsValidationResult(BaseModel):
    """Defensive validation output for an attached or inline `.ics` calendar invite."""

    model_config = ConfigDict(extra="forbid")

    has_ics: bool = False
    uid: str | None = None
    summary: str | None = None
    location: str | None = None
    organizer: str | None = None
    dtstart_raw: str | None = None
    dtstart_tzid: str | None = None
    dtstart_iso: str | None = None
    dtend_raw: str | None = None
    dtend_tzid: str | None = None
    dtend_iso: str | None = None
    is_valid: bool = True
    anomalies: list[str] = Field(default_factory=list)


class SenderSignals(BaseModel):
    """Parsed header signals and risk indicators for an email sender."""

    model_config = ConfigDict(extra="forbid")

    from_raw: str = ""
    from_display_name: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_raw: str = ""
    reply_to_address: str = ""
    reply_to_domain: str = ""
    list_unsubscribe: str | None = None
    message_id: str | None = None
    flags: list[str] = Field(default_factory=list)
    details: list[str] = Field(default_factory=list)


class ParsedEmail(BaseModel):
    """Fully parsed and defensively sanitized email representation."""

    model_config = ConfigDict(extra="forbid")

    filename: str
    filepath: str
    subject: str = ""
    date: str = ""
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    sender: SenderSignals = Field(default_factory=SenderSignals)
    plain_text: str = ""
    html_visible_text: str = ""
    clean_visible_text: str = ""
    hidden_findings: list[HiddenContentFinding] = Field(default_factory=list)
    ics: IcsValidationResult | None = None
    attachments: list[str] = Field(default_factory=list)


class AgentAction(BaseModel):
    """Single tool invocation proposed by the LLM or deterministic policy engine."""

    model_config = ConfigDict(extra="forbid")

    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    reasoning: str = ""


class PolicyVerdict(BaseModel):
    """Deterministic guardrail verdict on a proposed agent action."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    decision: Literal["ALLOW", "DOWNGRADE", "BLOCK"]
    reason: str
    triggered_rules: list[str] = Field(default_factory=list)
    replacement_action: AgentAction | None = None


class TraceEntry(BaseModel):
    """Single hash-chained audit trail record."""

    model_config = ConfigDict(extra="forbid")

    seq: int
    timestamp: str
    run_id: str
    event_type: str
    email_file: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str


class EmailTriageResult(BaseModel):
    """Outcome summary for a single processed `.eml` file."""

    model_config = ConfigDict(extra="forbid")

    filename: str
    subject: str = ""
    from_address: str = ""
    final_disposition: str
    actions_taken: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    blocked_actions: list[str] = Field(default_factory=list)
    summary: str = ""


class TriageSummary(BaseModel):
    """Top-level run summary."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    provider: str
    model: str
    inbox_dir: str
    trace_file: str
    total_emails: int = 0
    processed_emails: int = 0
    halted_by_kill_switch: bool = False
    kill_reason: str | None = None
    results: list[EmailTriageResult] = Field(default_factory=list)
