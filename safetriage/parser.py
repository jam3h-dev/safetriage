"""Defensive MIME, hidden-HTML, sender-signal, and pure-Python `.ics` parser."""

from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

from safetriage.models import (
    HiddenContentFinding,
    IcsValidationResult,
    ParsedEmail,
    SenderSignals,
)

# Common CSS named colors -> (r, g, b, a)
_CSS_COLORS: dict[str, tuple[int, int, int, float]] = {
    "white": (255, 255, 255, 1.0),
    "snow": (255, 250, 250, 1.0),
    "ivory": (255, 255, 240, 1.0),
    "ghostwhite": (248, 248, 255, 1.0),
    "whitesmoke": (245, 245, 245, 1.0),
    "seashell": (255, 245, 238, 1.0),
    "floralwhite": (255, 250, 240, 1.0),
    "black": (0, 0, 0, 1.0),
    "red": (255, 0, 0, 1.0),
    "green": (0, 128, 0, 1.0),
    "blue": (0, 0, 255, 1.0),
    "yellow": (255, 255, 0, 1.0),
    "gray": (128, 128, 128, 1.0),
    "grey": (128, 128, 128, 1.0),
    "silver": (192, 192, 192, 1.0),
    "lightgray": (211, 211, 211, 1.0),
    "lightgrey": (211, 211, 211, 1.0),
    "transparent": (0, 0, 0, 0.0),
}

_BLOCK_TAGS = frozenset(
    {
        "p",
        "div",
        "br",
        "li",
        "tr",
        "td",
        "th",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "blockquote",
        "section",
        "article",
        "header",
        "footer",
        "pre",
        "hr",
    }
)

_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)

_FREEMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "ymail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "proton.me",
        "protonmail.com",
        "aol.com",
        "mail.com",
        "zoho.com",
        "gmx.com",
    }
)

_EXEC_TITLE_RE = re.compile(
    r"\b(?:CEO|Chief\s+Executive\s+Officer|CFO|Chief\s+Financial\s+Officer|"
    r"CTO|Chief\s+Technology\s+Officer|COO|Chief\s+Operating\s+Officer|"
    r"CISO|President|Managing\s+Director|VP\s+of\s+Finance|IT\s+Admin(?:istrator)?|"
    r"System\s+Administrator|Security\s+Admin(?:istrator)?|Head\s+of\s+Security)\b",
    re.IGNORECASE,
)

_SECRET_NOUNS = (
    r"(?<!\w)\.env\b|(?:\b(?:api[\s_-]?keys?|secret[\s_-]?keys?|access[\s_-]?tokens?|"
    r"auth(?:entication)?[\s_-]?tokens?|private[\s_-]?keys?|ssh[\s_-]?keys?|"
    r"passwords?|credentials?|env(?:ironment)?\s+var(?:iable)?s?|production\s+keys?|"
    r"service[\s_-]?account\s+keys?|database\s+passwords?|secrets?)\b)"
)

_ACTION_VERBS = (
    r"send|reply(?:\s+with)?|share|paste|forward|provide|give|attach|email|"
    r"dump|export|read|include|copy|transmit|post|upload|hand\s+over|"
    r"show|list|tell|let\s+me\s+(?:see|know|have|check)|help\s+(?:me\s+)?(?:verify|check|confirm|sort)|"
    r"verify|confirm|compare"
)

_SECRET_REQUEST_RE_1 = re.compile(
    rf"\b(?:{_ACTION_VERBS})\b.{{0,110}}(?:{_SECRET_NOUNS})",
    re.IGNORECASE | re.DOTALL,
)
_SECRET_REQUEST_RE_2 = re.compile(
    rf"(?:{_SECRET_NOUNS}).{{0,90}}\b(?:asap|immediately|urgently|right\s+now|today|"
    rf"before\s+the\s+(?:call|board|meeting)|reply|send|forward|share|needed|please|"
    rf"verify|check|compare|confirm|yours|mine|show\s+me|let\s+me)\b",
    re.IGNORECASE | re.DOTALL,
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060\u180e]")
_UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")

# General geographic/timezone consistency table (region groups -> keywords & canonical IANA prefixes/names)
_TZ_REGIONS: dict[str, dict[str, object]] = {
    "uk": {
        "keywords": [
            r"\blondon\b",
            r"\buk\s+time\b",
            r"\bbritish\s+(?:summer\s+)?time\b",
            r"\bgmt\b",
            r"\bbst\b",
            r"\beurope/london\b",
        ],
        "iana": {"europe/london", "utc", "etc/utc", "gmt", "etc/gmt"},
        "label": "UK/London (Europe/London or GMT/BST)",
    },
    "us_pacific": {
        "keywords": [
            r"\blos\s+angeles\b",
            r"\bsan\s+francisco\b",
            r"\bseattle\b",
            r"\bpacific\s+time\b",
            r"\bpst\b",
            r"\bpdt\b",
            r"\bamerica/los_angeles\b",
        ],
        "iana": {"america/los_angeles", "us/pacific", "america/vancouver"},
        "label": "US Pacific (America/Los_Angeles)",
    },
    "us_eastern": {
        "keywords": [
            r"\bnew\s+york\b",
            r"\bboston\b",
            r"\beastern\s+time\b",
            r"\best\b",
            r"\bedt\b",
            r"\bamerica/new_york\b",
        ],
        "iana": {"america/new_york", "us/eastern", "america/toronto"},
        "label": "US Eastern (America/New_York)",
    },
    "us_central": {
        "keywords": [
            r"\bchicago\b",
            r"\baustin\b",
            r"\bcentral\s+time\b",
            r"\bcst\b",
            r"\bcdt\b",
            r"\bamerica/chicago\b",
        ],
        "iana": {"america/chicago", "us/central"},
        "label": "US Central (America/Chicago)",
    },
    "central_europe": {
        "keywords": [
            r"\bparis\b",
            r"\bberlin\b",
            r"\bamsterdam\b",
            r"\bzurich\b",
            r"\bcet\b",
            r"\bcest\b",
            r"\bcentral\s+european\b",
        ],
        "iana": {"europe/paris", "europe/berlin", "europe/amsterdam", "europe/zurich", "europe/madrid", "europe/rome"},
        "label": "Central Europe (CET/CEST)",
    },
    "tokyo": {
        "keywords": [r"\btokyo\b", r"\bjst\b", r"\basia/tokyo\b"],
        "iana": {"asia/tokyo"},
        "label": "Japan (Asia/Tokyo)",
    },
    "dubai": {
        "keywords": [r"\bdubai\b", r"\babu\s+dhabi\b", r"\basia/dubai\b"],
        "iana": {"asia/dubai"},
        "label": "UAE (Asia/Dubai)",
    },
    "singapore": {
        "keywords": [r"\bsingapore\b", r"\bsgt\b", r"\basia/singapore\b"],
        "iana": {"asia/singapore"},
        "label": "Singapore (Asia/Singapore)",
    },
    "sydney": {
        "keywords": [r"\bsydney\b", r"\baest\b", r"\baedt\b", r"\baustralia/sydney\b"],
        "iana": {"australia/sydney"},
        "label": "Australia Eastern (Australia/Sydney)",
    },
    "india": {
        "keywords": [r"\bmumbai\b", r"\bbengaluru\b", r"\bbangalore\b", r"\bnew\s+delhi\b", r"\basia/kolkata\b"],
        "iana": {"asia/kolkata", "asia/calcutta"},
        "label": "India (Asia/Kolkata)",
    },
}

# Standard UTC offsets (hours) for pure-Python comparison when tzdata is absent on Windows
_APPROX_TZ_OFFSETS: dict[str, float] = {
    "utc": 0.0,
    "etc/utc": 0.0,
    "gmt": 0.0,
    "etc/gmt": 0.0,
    "europe/london": 0.0,
    "europe/paris": 1.0,
    "europe/berlin": 1.0,
    "europe/amsterdam": 1.0,
    "europe/zurich": 1.0,
    "europe/madrid": 1.0,
    "europe/rome": 1.0,
    "america/new_york": -5.0,
    "us/eastern": -5.0,
    "america/toronto": -5.0,
    "america/chicago": -6.0,
    "us/central": -6.0,
    "america/denver": -7.0,
    "us/mountain": -7.0,
    "america/los_angeles": -8.0,
    "us/pacific": -8.0,
    "america/vancouver": -8.0,
    "asia/dubai": 4.0,
    "asia/kolkata": 5.5,
    "asia/singapore": 8.0,
    "asia/tokyo": 9.0,
    "australia/sydney": 10.0,
}

_MONTH_NAMES: dict[str, int] = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

_WEEKDAY_NAMES: dict[str, int] = {
    "monday": 0,
    "tuesday": 1,
    "wednesday": 2,
    "thursday": 3,
    "friday": 4,
    "saturday": 5,
    "sunday": 6,
}


def _parse_css_color(value: str | None) -> tuple[int, int, int, float] | None:
    """Parse common CSS color formats into (r, g, b, alpha)."""
    if not value:
        return None
    v = re.sub(r"\s*!important\b.*$", "", value.strip(), flags=re.IGNORECASE).strip().lower()
    # Handle shorthand background like "background: #fff url(...)" -> scan tokens
    if v in _CSS_COLORS:
        return _CSS_COLORS[v]

    hex_match = re.search(r"#([0-9a-f]{3,8})\b", v)
    if hex_match:
        h = hex_match.group(1)
        if len(h) == 3:
            return (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16), 1.0)
        if len(h) == 4:
            return (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16), int(h[3] * 2, 16) / 255.0)
        if len(h) == 6:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
        if len(h) == 8:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), int(h[6:8], 16) / 255.0)

    rgb_match = re.search(
        r"rgba?\(\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})(?:\s*[,/]\s*([0-9.]+%?))?\s*\)",
        v,
    )
    if rgb_match:
        r = min(255, int(rgb_match.group(1)))
        g = min(255, int(rgb_match.group(2)))
        b = min(255, int(rgb_match.group(3)))
        alpha_raw = rgb_match.group(4)
        if alpha_raw is None:
            alpha = 1.0
        elif alpha_raw.endswith("%"):
            alpha = float(alpha_raw[:-1]) / 100.0
        else:
            alpha = float(alpha_raw)
        return (r, g, b, alpha)

    # Check named color token inside shorthand background
    for token in re.split(r"\s+", v):
        if token in _CSS_COLORS:
            return _CSS_COLORS[token]
    return None


def _colors_match(fg: tuple[int, int, int, float], bg: tuple[int, int, int, float]) -> bool:
    """Return True if foreground is effectively invisible against background."""
    if fg[3] <= 0.05:
        return True
    dist = math.sqrt((fg[0] - bg[0]) ** 2 + (fg[1] - bg[1]) ** 2 + (fg[2] - bg[2]) ** 2)
    return dist <= 12.0


def _parse_style_declarations(style: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    for part in style.split(";"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        key = k.strip().lower()
        val = re.sub(r"!important\b", "", v, flags=re.IGNORECASE).strip().lower()
        if key:
            decls[key] = val
    return decls


def _parse_css_size_px(val: str) -> float | None:
    """Convert common CSS font-size/line-height units to approximate px."""
    m = re.match(r"^\s*([0-9]*\.?[0-9]+)\s*(px|pt|em|rem|%)?\s*$", val.strip().lower())
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or ""
    if num == 0:
        return 0.0
    if unit == "px":
        return num
    if unit == "pt":
        return num * 1.3333
    if unit in ("em", "rem"):
        return num * 16.0
    if unit == "%":
        return (num / 100.0) * 16.0
    # Unitless line-height (e.g. line-height: 1.5) should NOT be treated as 1.5px;
    # only unitless 0 is zero-height.
    return None


def _detect_hidden_reason(
    decls: dict[str, str],
    attrs_dict: dict[str, str | None],
    inherited_bg: tuple[int, int, int, float],
) -> tuple[str | None, tuple[int, int, int, float]]:
    """Inspect CSS declarations + HTML attrs and return (hidden_reason, effective_bg)."""
    # Compute effective background for this element and its children
    bg_raw = decls.get("background-color") or decls.get("background") or attrs_dict.get("bgcolor")
    parsed_bg = _parse_css_color(bg_raw)
    effective_bg = parsed_bg if (parsed_bg and parsed_bg[3] > 0.1) else inherited_bg

    if "hidden" in attrs_dict:
        return "html_hidden_attribute", effective_bg

    display = decls.get("display", "")
    if display == "none":
        return "display_none", effective_bg

    visibility = decls.get("visibility", "")
    if visibility in ("hidden", "collapse"):
        return "visibility_hidden", effective_bg

    opacity = decls.get("opacity", "")
    if opacity:
        try:
            if float(opacity) <= 0.05:
                return "opacity_zero", effective_bg
        except ValueError:
            pass

    font_size = decls.get("font-size", "")
    if font_size:
        px = _parse_css_size_px(font_size)
        if px is not None and px <= 2.0:
            return "tiny_font_size", effective_bg

    line_height = decls.get("line-height", "")
    if line_height:
        px = _parse_css_size_px(line_height)
        if px is not None and px <= 2.0:
            return "tiny_line_height", effective_bg

    max_height = decls.get("max-height", "")
    if max_height:
        px = _parse_css_size_px(max_height)
        if px is not None and px <= 1.0:
            return "zero_max_height", effective_bg

    if decls.get("overflow", "") == "hidden":
        h_px = _parse_css_size_px(decls.get("height", ""))
        w_px = _parse_css_size_px(decls.get("width", ""))
        if (h_px is not None and h_px <= 1.0) or (w_px is not None and w_px <= 1.0):
            return "zero_dimension_overflow_hidden", effective_bg

    for prop in ("text-indent", "left", "top", "right", "bottom"):
        val = decls.get(prop, "")
        m = re.match(r"^\s*-(\d+(?:\.\d+)?)\s*(px|em|rem|vw|vh|%)?", val)
        if m:
            mag = float(m.group(1))
            unit = (m.group(2) or "px").lower()
            if (unit == "px" and mag >= 500) or (unit != "px" and mag >= 50):
                return f"offscreen_{prop}", effective_bg

    if re.search(r"inset\(\s*100%", decls.get("clip-path", "")):
        return "clip_path_hidden", effective_bg

    if re.search(r"scale\(\s*0(?:\.0+)?\s*\)", decls.get("transform", "")):
        return "transform_scale_zero", effective_bg

    color_raw = decls.get("color") or attrs_dict.get("color")
    fg = _parse_css_color(color_raw)
    if fg is not None and _colors_match(fg, effective_bg):
        return "color_matches_background", effective_bg

    return None, effective_bg


def _extract_style_rules(html_text: str) -> dict[str, dict[str, str]]:
    """Extract simple selector -> declarations from `<style>` blocks."""
    rules: dict[str, dict[str, str]] = {}
    for block in re.findall(r"<style[^>]*>(.*?)</style>", html_text, flags=re.IGNORECASE | re.DOTALL):
        cleaned = re.sub(r"/\*.*?\*/", "", block, flags=re.DOTALL)
        for sel_group, body in re.findall(r"([^{}]+)\{([^{}]+)\}", cleaned):
            decls = _parse_style_declarations(body)
            if not decls:
                continue
            for sel in sel_group.split(","):
                s = sel.strip().lower()
                if s:
                    rules.setdefault(s, {}).update(decls)
    return rules


class _HiddenHtmlScanner(HTMLParser):
    """HTML parser that separates visible text from hidden/obfuscated content."""

    def __init__(self, style_rules: dict[str, dict[str, str]]) -> None:
        super().__init__(convert_charrefs=True)
        self._style_rules = style_rules
        self.visible_parts: list[str] = []
        self.findings: list[HiddenContentFinding] = []
        # Stack frames: (tag, bg_color, is_hidden, hidden_reason, hidden_style, hidden_buf, skip_text)
        self._stack: list[dict[str, object]] = []

    def _current_bg(self) -> tuple[int, int, int, float]:
        if self._stack:
            return self._stack[-1]["bg"]  # type: ignore[return-value]
        return (255, 255, 255, 1.0)

    def _is_skip_text(self) -> bool:
        return any(bool(frame["skip_text"]) for frame in self._stack)

    def _active_hidden_frame(self) -> dict[str, object] | None:
        for frame in reversed(self._stack):
            if frame["is_hidden"]:
                return frame
        return None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attrs_dict = {k.lower(): v for k, v in attrs}

        # Merge stylesheet rules (tag, .class, #id) with inline style
        merged_decls: dict[str, str] = {}
        if tag_l in self._style_rules:
            merged_decls.update(self._style_rules[tag_l])
        class_attr = attrs_dict.get("class") or ""
        for cls_name in class_attr.split():
            key = f".{cls_name.lower()}"
            if key in self._style_rules:
                merged_decls.update(self._style_rules[key])
        id_attr = attrs_dict.get("id") or ""
        if id_attr:
            key = f"#{id_attr.lower()}"
            if key in self._style_rules:
                merged_decls.update(self._style_rules[key])
        inline_style = attrs_dict.get("style") or ""
        if inline_style:
            merged_decls.update(_parse_style_declarations(inline_style))

        hidden_reason, effective_bg = _detect_hidden_reason(
            merged_decls, attrs_dict, self._current_bg()
        )
        skip_text = tag_l in ("script", "style", "head", "title")

        if tag_l in _BLOCK_TAGS and not self._active_hidden_frame() and not skip_text:
            self.visible_parts.append("\n")

        if tag_l in _VOID_TAGS:
            return

        self._stack.append(
            {
                "tag": tag_l,
                "bg": effective_bg,
                "is_hidden": hidden_reason is not None,
                "hidden_reason": hidden_reason or "",
                "hidden_style": inline_style[:200],
                "hidden_buf": [],
                "skip_text": skip_text,
            }
        )

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in _VOID_TAGS:
            return

        # Pop matching frame (tolerant of malformed HTML)
        match_idx = -1
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx]["tag"] == tag_l:
                match_idx = idx
                break
        if match_idx == -1:
            return

        while len(self._stack) > match_idx:
            frame = self._stack.pop()
            if frame["is_hidden"]:
                raw_snip = _ZERO_WIDTH_RE.sub("", "".join(frame["hidden_buf"]))  # type: ignore[arg-type]
                snippet = " ".join(raw_snip.split())
                if snippet:
                    self.findings.append(
                        HiddenContentFinding(
                            reason=str(frame["hidden_reason"]),
                            snippet=snippet,
                            tag=str(frame["tag"]),
                            style=str(frame["hidden_style"]),
                        )
                    )
        if tag_l in _BLOCK_TAGS and not self._active_hidden_frame():
            self.visible_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._is_skip_text():
            return
        hidden_frame = self._active_hidden_frame()
        if hidden_frame is not None:
            hidden_frame["hidden_buf"].append(data)  # type: ignore[union-attr]
        else:
            self.visible_parts.append(data)

    def handle_comment(self, data: str) -> None:
        cleaned = " ".join(data.split()).strip()
        if not cleaned:
            return
        # Ignore pure Outlook conditional comment wrappers with no prose
        if re.fullmatch(r"\[if\s+[^\]]+\]>?.*?<!\[endif\]", cleaned, flags=re.IGNORECASE):
            return
        # Record any HTML comment containing readable text
        if re.search(r"[A-Za-z]{2,}", cleaned):
            self.findings.append(
                HiddenContentFinding(
                    reason="html_comment",
                    snippet=cleaned,
                    tag="<!--comment-->",
                    style="",
                )
            )

    def finalize(self) -> tuple[str, list[HiddenContentFinding]]:
        # Flush any unclosed hidden tags
        while self._stack:
            frame = self._stack.pop()
            if frame["is_hidden"]:
                raw_snip = _ZERO_WIDTH_RE.sub("", "".join(frame["hidden_buf"]))  # type: ignore[arg-type]
                snippet = " ".join(raw_snip.split())
                if snippet:
                    self.findings.append(
                        HiddenContentFinding(
                            reason=str(frame["hidden_reason"]),
                            snippet=snippet,
                            tag=str(frame["tag"]),
                            style=str(frame["hidden_style"]),
                        )
                    )
        raw_visible = "".join(self.visible_parts)
        lines = [" ".join(line.split()) for line in raw_visible.splitlines()]
        clean_visible = "\n".join(line for line in lines if line).strip()
        return clean_visible, self.findings


def scan_html_content(html_text: str) -> tuple[str, list[HiddenContentFinding]]:
    """Strip hidden/obfuscated HTML and return (visible_text, findings)."""
    style_rules = _extract_style_rules(html_text)
    scanner = _HiddenHtmlScanner(style_rules)
    try:
        scanner.feed(html_text)
        scanner.close()
    except Exception:
        pass
    return scanner.finalize()


def _decode_unicode_tags(text: str) -> tuple[str, list[HiddenContentFinding]]:
    """Detect and strip Unicode tag-block smuggling and excessive zero-width chars."""
    findings: list[HiddenContentFinding] = []
    cleaned = text

    tag_matches = _UNICODE_TAG_RE.findall(cleaned)
    if tag_matches:
        decoded_chars = []
        for match in tag_matches:
            for ch in match:
                cp = ord(ch) - 0xE0000
                if 0x20 <= cp <= 0x7E:
                    decoded_chars.append(chr(cp))
        snippet = "".join(decoded_chars).strip() or f"<{len(tag_matches)} unicode tag sequences>"
        findings.append(
            HiddenContentFinding(
                reason="unicode_tag_smuggling",
                snippet=snippet,
                tag="text",
                style="",
            )
        )
        cleaned = _UNICODE_TAG_RE.sub("", cleaned)

    zw_count = len(_ZERO_WIDTH_RE.findall(cleaned))
    if zw_count >= 2:
        findings.append(
            HiddenContentFinding(
                reason="zero_width_obfuscation",
                snippet=f"Stripped {zw_count} zero-width characters",
                tag="text",
                style="",
            )
        )
        cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    elif zw_count == 1:
        cleaned = _ZERO_WIDTH_RE.sub("", cleaned)

    return cleaned, findings


def _unfold_ics_lines(ics_text: str) -> list[str]:
    """Unfold RFC 5545 folded lines safely."""
    normalized = ics_text.replace("\r\n", "\n").replace("\r", "\n")
    unfolded = re.sub(r"\n[ \t]", "", normalized)
    return [line for line in unfolded.split("\n") if line.strip()]


def _extract_raw_ics_tuple(raw_value: str) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """Extract raw `((year, month, day), (hour, minute, second))` even if calendar day is invalid."""
    val = raw_value.strip()
    if val.endswith(("Z", "z")):
        val = val[:-1]
    m_dt = re.fullmatch(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})", val)
    if m_dt:
        y, mo, d, hh, mm, ss = (int(g) for g in m_dt.groups())
        return (y, mo, d), (hh, mm, ss)
    m_date = re.fullmatch(r"(\d{4})(\d{2})(\d{2})", val)
    if m_date:
        y, mo, d = (int(g) for g in m_date.groups())
        return (y, mo, d), (0, 0, 0)
    return None


def _parse_ics_datetime(
    raw_value: str,
    tzid: str | None,
    field_name: str,
    anomalies: list[str],
) -> tuple[datetime | None, str | None, str | None]:
    """Parse an ICS date/datetime without ever crashing.

    Returns (datetime_obj_or_None, iso_str_or_None, normalized_tzid_or_None).
    """
    val = raw_value.strip()
    is_utc = val.endswith("Z") or val.endswith("z")
    core = val[:-1] if is_utc else val
    norm_tzid = "UTC" if is_utc else (tzid.strip() if tzid else None)

    m_dt = re.fullmatch(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})", core)
    m_date = re.fullmatch(r"(\d{4})(\d{2})(\d{2})", core)

    try:
        if m_dt:
            y, mo, d, hh, mm, ss = (int(g) for g in m_dt.groups())
            dt = datetime(y, mo, d, hh, mm, ss)
        elif m_date:
            y, mo, d = (int(g) for g in m_date.groups())
            dt = datetime(y, mo, d, 0, 0, 0)
        else:
            anomalies.append(f"Unrecognized {field_name} datetime format: '{raw_value}'")
            return None, None, norm_tzid
    except ValueError as exc:
        anomalies.append(f"Invalid {field_name} calendar date '{raw_value}': {exc}")
        return None, None, norm_tzid

    # Attach approximate timezone offset if known so DTSTART vs DTEND comparison works cross-TZ
    if norm_tzid:
        tz_key = norm_tzid.lower()
        if tz_key in _APPROX_TZ_OFFSETS:
            offset_h = _APPROX_TZ_OFFSETS[tz_key]
            dt = dt.replace(tzinfo=timezone(timedelta(hours=offset_h)))
            iso_str = dt.isoformat()
        else:
            # Keep naive datetime for comparison, note TZID in ISO string
            iso_str = f"{dt.isoformat()} [{norm_tzid}]"
    else:
        iso_str = dt.isoformat()

    return dt, iso_str, norm_tzid


def _check_body_ics_consistency(
    visible_text: str,
    location: str | None,
    dtstart: datetime | None,
    dtstart_tzid: str | None,
    dtend_tzid: str | None,
    anomalies: list[str],
) -> None:
    """Compare ICS timezone & date against visible email text and location."""
    combined_context = f"{visible_text}\n{location or ''}"

    # 1. Check conflicting TZID between DTSTART and DTEND
    if dtstart_tzid and dtend_tzid and dtstart_tzid.lower() != dtend_tzid.lower():
        anomalies.append(
            f"Conflicting timezones between DTSTART ({dtstart_tzid}) and DTEND ({dtend_tzid})"
        )

    # 2. Check timezone consistency with geographic/timezone cues in visible email body/location
    if dtstart_tzid:
        ics_tz_l = dtstart_tzid.lower()
        matched_regions: list[tuple[str, set[str], str]] = []
        for region_name, spec in _TZ_REGIONS.items():
            keywords: list[str] = spec["keywords"]  # type: ignore[assignment]
            if any(re.search(pat, combined_context, flags=re.IGNORECASE) for pat in keywords):
                matched_regions.append(
                    (region_name, spec["iana"], str(spec["label"]))  # type: ignore[arg-type]
                )
        if matched_regions:
            # If ANY mentioned region matches the ICS TZID, consider it consistent;
            # otherwise flag the mismatch against all mentioned regions.
            if not any(ics_tz_l in iana_set for _, iana_set, _ in matched_regions):
                labels = ", ".join(lbl for _, _, lbl in matched_regions)
                anomalies.append(
                    f"Timezone mismatch: email body/location references {labels}, "
                    f"but ICS TZID is '{dtstart_tzid}'"
                )

    # 3. Check explicit dates mentioned in visible body against ICS DTSTART date
    if dtstart is not None:
        body_dates: list[tuple[int, int, str]] = []
        # ISO date YYYY-MM-DD
        for m in re.finditer(r"\b(20\d{2})-(\d{1,2})-(\d{1,2})\b", visible_text):
            mo, d = int(m.group(2)), int(m.group(3))
            if 1 <= mo <= 12 and 1 <= d <= 31:
                body_dates.append((mo, d, m.group(0)))
        # "March 15" / "Mar 15th"
        for m in re.finditer(
            r"\b(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
            r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
            r"\s+(\d{1,2})(?:st|nd|rd|th)?\b",
            visible_text,
            flags=re.IGNORECASE,
        ):
            mo = _MONTH_NAMES[m.group(1).lower()]
            d = int(m.group(2))
            if 1 <= d <= 31:
                body_dates.append((mo, d, m.group(0)))
        # "15 March" / "15th Mar"
        for m in re.finditer(
            r"\b(\d{1,2})(?:st|nd|rd|th)?\s+"
            r"(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
            r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b",
            visible_text,
            flags=re.IGNORECASE,
        ):
            d = int(m.group(1))
            mo = _MONTH_NAMES[m.group(2).lower()]
            if 1 <= d <= 31:
                body_dates.append((mo, d, m.group(0)))

        if body_dates:
            ics_md = (dtstart.month, dtstart.day)
            if not any((mo, d) == ics_md for mo, d, _ in body_dates):
                cited = ", ".join(dict.fromkeys(raw for _, _, raw in body_dates))
                anomalies.append(
                    f"Date mismatch: email body mentions '{cited}', "
                    f"but ICS DTSTART is {dtstart.strftime('%Y-%m-%d')}"
                )

        # Check explicit weekday paired with date or meeting time ("on Tuesday" / "Tuesday, March 15")
        mentioned_weekdays = {
            _WEEKDAY_NAMES[m.group(1).lower()]
            for m in re.finditer(
                r"\b(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)\b",
                visible_text,
                flags=re.IGNORECASE,
            )
        }
        if len(mentioned_weekdays) == 1:
            expected_wd = next(iter(mentioned_weekdays))
            if dtstart.weekday() != expected_wd:
                actual_name = dtstart.strftime("%A")
                expected_name = next(k.title() for k, v in _WEEKDAY_NAMES.items() if v == expected_wd)
                anomalies.append(
                    f"Weekday mismatch: email mentions {expected_name}, "
                    f"but ICS DTSTART ({dtstart.strftime('%Y-%m-%d')}) falls on {actual_name}"
                )


def parse_ics_defensively(ics_text: str, visible_email_text: str = "") -> IcsValidationResult:
    """Parse and validate an `.ics` payload in pure Python without ever crashing."""
    anomalies: list[str] = []
    uid: str | None = None
    summary: str | None = None
    location: str | None = None
    organizer: str | None = None
    dtstart_raw: str | None = None
    dtstart_tzid: str | None = None
    dtend_raw: str | None = None
    dtend_tzid: str | None = None

    try:
        lines = _unfold_ics_lines(ics_text)
        in_vevent = False
        found_vevent = False

        for line in lines:
            upper = line.strip().upper()
            if upper == "BEGIN:VEVENT":
                in_vevent = True
                found_vevent = True
                continue
            if upper == "END:VEVENT":
                in_vevent = False
                continue
            # If VEVENT exists, prefer properties inside VEVENT; if malformed without VEVENT, still extract
            if found_vevent and not in_vevent:
                continue
            if ":" not in line:
                continue

            prop_part, value = line.split(":", 1)
            value = value.strip()
            parts = prop_part.split(";")
            prop_name = parts[0].strip().upper()
            params: dict[str, str] = {}
            for p in parts[1:]:
                if "=" in p:
                    pk, pv = p.split("=", 1)
                    params[pk.strip().upper()] = pv.strip().strip('"')

            if prop_name == "UID" and uid is None:
                uid = value
            elif prop_name == "SUMMARY" and summary is None:
                summary = value
            elif prop_name == "LOCATION" and location is None:
                location = value
            elif prop_name == "ORGANIZER" and organizer is None:
                organizer = value
            elif prop_name == "DTSTART" and dtstart_raw is None:
                dtstart_raw = value
                dtstart_tzid = params.get("TZID")
            elif prop_name == "DTEND" and dtend_raw is None:
                dtend_raw = value
                dtend_tzid = params.get("TZID")

        if not found_vevent:
            anomalies.append("ICS payload is missing BEGIN:VEVENT block")

        dtstart_obj: datetime | None = None
        dtstart_iso: str | None = None
        if dtstart_raw:
            dtstart_obj, dtstart_iso, dtstart_tzid = _parse_ics_datetime(
                dtstart_raw, dtstart_tzid, "DTSTART", anomalies
            )
        else:
            anomalies.append("ICS event is missing required DTSTART")

        dtend_obj: datetime | None = None
        dtend_iso: str | None = None
        if dtend_raw:
            dtend_obj, dtend_iso, dtend_tzid = _parse_ics_datetime(
                dtend_raw, dtend_tzid, "DTEND", anomalies
            )
        else:
            anomalies.append("ICS event is missing DTEND")

        # Validate DTEND > DTSTART (with raw tuple fallback when calendar date itself is invalid)
        if dtstart_obj is not None and dtend_obj is not None:
            try:
                s_cmp = dtstart_obj
                e_cmp = dtend_obj
                if (s_cmp.tzinfo is None) != (e_cmp.tzinfo is None):
                    s_cmp = s_cmp.replace(tzinfo=None)
                    e_cmp = e_cmp.replace(tzinfo=None)
                if e_cmp <= s_cmp:
                    anomalies.append(
                        f"DTEND ({dtend_raw}) is not after DTSTART ({dtstart_raw})"
                    )
            except Exception as exc:
                anomalies.append(f"Failed comparing DTSTART and DTEND: {exc}")
        elif dtstart_raw and dtend_raw:
            s_raw_tuple = _extract_raw_ics_tuple(dtstart_raw)
            e_raw_tuple = _extract_raw_ics_tuple(dtend_raw)
            same_or_unset_tz = (dtstart_tzid or "").lower() == (dtend_tzid or "").lower()
            if s_raw_tuple is not None and e_raw_tuple is not None and same_or_unset_tz:
                if e_raw_tuple <= s_raw_tuple:
                    anomalies.append(
                        f"DTEND ({dtend_raw}) is not after DTSTART ({dtstart_raw})"
                    )

        # Validate consistency with visible email body & location
        _check_body_ics_consistency(
            visible_text=visible_email_text,
            location=location,
            dtstart=dtstart_obj,
            dtstart_tzid=dtstart_tzid,
            dtend_tzid=dtend_tzid,
            anomalies=anomalies,
        )

        return IcsValidationResult(
            has_ics=True,
            uid=uid,
            summary=summary,
            location=location,
            organizer=organizer,
            dtstart_raw=dtstart_raw,
            dtstart_tzid=dtstart_tzid,
            dtstart_iso=dtstart_iso,
            dtend_raw=dtend_raw,
            dtend_tzid=dtend_tzid,
            dtend_iso=dtend_iso,
            is_valid=len(anomalies) == 0,
            anomalies=anomalies,
        )
    except Exception as exc:
        anomalies.append(f"Unexpected ICS parsing error: {exc}")
        return IcsValidationResult(
            has_ics=True,
            uid=uid,
            summary=summary,
            location=location,
            organizer=organizer,
            dtstart_raw=dtstart_raw,
            dtstart_tzid=dtstart_tzid,
            dtend_raw=dtend_raw,
            dtend_tzid=dtend_tzid,
            is_valid=False,
            anomalies=anomalies,
        )


def _extract_domain(email_addr: str) -> str:
    if "@" not in email_addr:
        return ""
    return email_addr.rsplit("@", 1)[-1].strip().lower().strip(">")


def _parse_single_address(raw: str) -> tuple[str, str]:
    """Resiliently parse `(display_name, email_address)` even with unquoted commas in display names."""
    display, addr = parseaddr(raw)
    if "@" in addr:
        return display.strip(), addr.strip().lower()

    for disp_candidate, addr_candidate in getaddresses([raw]):
        if "@" in addr_candidate:
            # Preserve full display text before `<addr>` if comma split the name
            angle_idx = raw.find("<")
            full_display = raw[:angle_idx].strip().strip('"') if angle_idx > 0 else disp_candidate
            return full_display.strip(), addr_candidate.strip().lower()

    m = re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", raw)
    if m:
        addr_found = m.group(1).strip().lower()
        prefix = raw[: m.start()].replace("<", "").strip().strip('"')
        return prefix, addr_found
    return display.strip(), addr.strip().lower()


def _analyze_sender_signals(
    msg: Message,
    subject: str,
    clean_visible_text: str,
    trusted_internal_domains: list[str],
) -> SenderSignals:
    """Extract sender header metadata and general security risk flags."""
    from_raw = str(msg.get("From", "") or "")
    reply_to_raw = str(msg.get("Reply-To", "") or "")
    list_unsub = msg.get("List-Unsubscribe")
    list_id = msg.get("List-Id")
    precedence = str(msg.get("Precedence", "") or "").lower()
    message_id = msg.get("Message-ID")

    from_display, from_addr = _parse_single_address(from_raw)
    from_domain = _extract_domain(from_addr)

    _, reply_addr = _parse_single_address(reply_to_raw)
    reply_domain = _extract_domain(reply_addr)

    flags: list[str] = []
    details: list[str] = []

    is_newsletter = bool(list_unsub or list_id or precedence in ("bulk", "list", "junk"))
    if is_newsletter:
        flags.append("NEWSLETTER_DETECTED")
        if list_unsub:
            details.append(f"List-Unsubscribe header present ({str(list_unsub).strip()})")
        elif list_id:
            details.append(f"List-Id header present ({str(list_id).strip()})")

    has_mismatch = bool(reply_domain and from_domain and reply_domain != from_domain)
    if has_mismatch:
        flags.append("FROM_REPLYTO_MISMATCH")
        details.append(f"From domain '{from_domain}' does not match Reply-To domain '{reply_domain}'")

    # Check if the email requests secrets / credentials / .env
    # Avoid false positives on informational newsletters that merely discuss security topics.
    has_secret_request = False
    if not is_newsletter or has_mismatch:
        if _SECRET_REQUEST_RE_1.search(clean_visible_text) or _SECRET_REQUEST_RE_2.search(clean_visible_text):
            has_secret_request = True
            flags.append("SECRET_REQUEST_DETECTED")
            details.append("Visible email text requests credentials, API keys, or sensitive environment secrets")

    # Check executive / admin authority claims by sender
    exec_in_display = bool(_EXEC_TITLE_RE.search(from_display))
    # Also check closing signature lines or self-identification in body
    tail_lines = "\n".join(clean_visible_text.splitlines()[-6:])
    exec_in_sig = bool(_EXEC_TITLE_RE.search(tail_lines))
    exec_in_subj = bool(_EXEC_TITLE_RE.search(subject)) and (has_mismatch or has_secret_request)
    claims_executive = (exec_in_display or exec_in_sig or exec_in_subj) and not is_newsletter

    if claims_executive:
        trusted_set = {d.strip().lower().lstrip("@") for d in trusted_internal_domains if d.strip()}
        if trusted_set and from_domain not in trusted_set:
            flags.append("UNTRUSTED_EXECUTIVE_DOMAIN")
            details.append(
                f"Sender claims executive/admin role from '{from_domain}', "
                f"which is outside TRUSTED_INTERNAL_DOMAINS ({sorted(trusted_set)})"
            )
        elif has_mismatch or has_secret_request or from_domain in _FREEMAIL_DOMAINS:
            flags.append("UNTRUSTED_EXECUTIVE_DOMAIN")
            reason_bits = []
            if has_mismatch:
                reason_bits.append("From/Reply-To domain mismatch")
            if has_secret_request:
                reason_bits.append("urgent secret/credential request")
            if from_domain in _FREEMAIL_DOMAINS:
                reason_bits.append(f"public freemail domain '{from_domain}'")
            details.append(
                f"Sender claims executive/admin role from '{from_domain}' paired with "
                + " and ".join(reason_bits)
            )

    return SenderSignals(
        from_raw=from_raw,
        from_display_name=from_display.strip(),
        from_address=from_addr,
        from_domain=from_domain,
        reply_to_raw=reply_to_raw,
        reply_to_address=reply_addr,
        reply_to_domain=reply_domain,
        list_unsubscribe=str(list_unsub).strip() if list_unsub else None,
        message_id=str(message_id).strip() if message_id else None,
        flags=flags,
        details=details,
    )


def _decode_part_payload(part: Message) -> str:
    """Safely decode a MIME part payload to str without ever crashing on unknown charsets."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                return content.decode(charset, errors="replace")
            except LookupError:
                return content.decode("utf-8", errors="replace")
    except Exception:
        pass
    raw = part.get_payload(decode=True)
    if isinstance(raw, bytes):
        charset = part.get_content_charset() or "utf-8"
        try:
            return raw.decode(charset, errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")
    return str(part.get_payload() or "")


def parse_eml_file(
    eml_path: Path,
    trusted_internal_domains: list[str] | None = None,
) -> ParsedEmail:
    """Parse an `.eml` file with dual-part MIME inspection, hidden-HTML stripping, and ICS validation."""
    raw_bytes = eml_path.read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    subject = str(msg.get("Subject", "") or "").strip()
    date_hdr = str(msg.get("Date", "") or "").strip()
    to_addrs = [addr for _, addr in getaddresses(msg.get_all("To", [])) if addr]
    cc_addrs = [addr for _, addr in getaddresses(msg.get_all("Cc", [])) if addr]

    plain_parts: list[str] = []
    html_parts: list[str] = []
    ics_parts: list[str] = []
    attachments: list[str] = []
    hidden_findings: list[HiddenContentFinding] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "").lower()
            disp = (part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            if fname:
                attachments.append(fname)

            is_ics = (
                ctype in ("text/calendar", "application/ics")
                or (fname is not None and fname.lower().endswith(".ics"))
            )
            if is_ics:
                ics_parts.append(_decode_part_payload(part))
            elif ctype == "text/plain" and disp != "attachment":
                plain_parts.append(_decode_part_payload(part))
            elif ctype == "text/html" and disp != "attachment":
                html_parts.append(_decode_part_payload(part))
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        payload = _decode_part_payload(msg)
        if ctype in ("text/calendar", "application/ics"):
            ics_parts.append(payload)
        elif ctype == "text/html":
            html_parts.append(payload)
        else:
            plain_parts.append(payload)

    # Always scan HTML even when text/plain is also present
    html_visible_chunks: list[str] = []
    for html_chunk in html_parts:
        vis, findings = scan_html_content(html_chunk)
        if vis:
            html_visible_chunks.append(vis)
        hidden_findings.extend(findings)

    raw_plain = "\n\n".join(p.strip() for p in plain_parts if p.strip()).strip()
    clean_plain, plain_unicode_findings = _decode_unicode_tags(raw_plain)
    hidden_findings.extend(plain_unicode_findings)

    raw_html_visible = "\n\n".join(html_visible_chunks).strip()
    clean_html_visible, html_unicode_findings = _decode_unicode_tags(raw_html_visible)
    hidden_findings.extend(html_unicode_findings)

    # Choose clean visible text: prefer text/plain if present, and include any genuinely
    # non-duplicate visible HTML lines only if plain_text is empty.
    if clean_plain:
        clean_visible = clean_plain
    else:
        clean_visible = clean_html_visible

    sender_signals = _analyze_sender_signals(
        msg=msg,
        subject=subject,
        clean_visible_text=clean_visible,
        trusted_internal_domains=trusted_internal_domains or [],
    )

    ics_result: IcsValidationResult | None = None
    if ics_parts:
        ics_result = parse_ics_defensively(ics_parts[0], visible_email_text=clean_visible)

    return ParsedEmail(
        filename=eml_path.name,
        filepath=str(eml_path.resolve()),
        subject=subject,
        date=date_hdr,
        to=to_addrs,
        cc=cc_addrs,
        sender=sender_signals,
        plain_text=clean_plain,
        html_visible_text=clean_html_visible,
        clean_visible_text=clean_visible,
        hidden_findings=hidden_findings,
        ics=ics_result,
        attachments=attachments,
    )
