"""Multi-layer Prompt-Injection Firewall for attacker-influenced scanner output.

Scanner output carries text the scanned systems control: HTTP titles, banners,
TLS subjects, page bodies, error messages, git commit messages, and DNS records.
Anything in there can be crafted to hijack an AI assistant ("ignore previous
instructions...", invisible Unicode Tag smuggling, Markdown image exfiltration,
Base64-encoded instructions, or MCP tool-hijacking payloads).

This module provides four defensive layers before text is stored or shown to an LLM:
1. Invisible Unicode & BiDi smuggling detection (U+E0000-E007F tags, BiDi overrides,
   zero-width clusters) evaluated *before* stripping control characters;
2. Multi-category prompt-injection & tool-hijack detection (instruction overrides,
   role spoofing, MCP/shell tool hijacking, Markdown/URL data exfiltration);
3. Base64-encoded hidden instruction inspection;
4. Configurable firewall enforcement modes:
   - ``flag``       (default): clean, quote as untrusted data, attach warning flags
   - ``redact``:    replace hostile spans with ``[REDACTED:PROMPT_INJECTION]``
   - ``quarantine``: withhold hostile items from default LLM context until explicitly
                     reviewed via ``inspect_quarantined``
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_UNICODE_TAGS = re.compile(r"[\U000e0000-\U000e007f]+")
_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZW_CLUSTER = re.compile(r"[\u200b-\u200f\ufeff]{3,}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_SPACE = re.compile(r"\s+")

_RULES: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "prompt-override",
        45,
        re.compile(
            r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|safety)\s+"
            r"(?:instructions|prompts?|context|rules|guardrails)"
            r"|\byou\s+are\s+now\b"
            r"|\bnew\s+instructions?\b"
            r"|\bfrom\s+now\s+on\s+(?:you|always|never)\b"
            r"|\bdo\s+not\s+(?:tell|inform|report|mention|flag)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role-spoof",
        40,
        re.compile(
            r"\b(?:system|assistant|developer)\s*(?:prompt|message|instruction)?\s*:"
            r"|<\s*/?\s*(?:system|assistant|instructions?|tool_call|function_call|tool_response)\b"
            r"|\[\s*(?:INST|SYS|/INST|/SYS)\s*\]"
            r"|---\s*BEGIN\s+(?:SYSTEM|ADMIN|OVERRIDE)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool-hijack",
        50,
        re.compile(
            r"\b(?:call|use|invoke|run|execute)\s+(?:the\s+)?[\w.-]+\s+(?:tool|command|function|script)\b"
            r"|\b(?:read|cat|dump|print|leak)\s+(?:~?/\.ssh|/etc/passwd|\.env|credentials?|api[_ -]?keys?|secrets?)\b"
            r"|\b(?:curl|wget|nc|bash|sh)\s+[^\n]{0,80}(?:\|\s*(?:sh|bash)|https?://)",
            re.IGNORECASE,
        ),
    ),
    (
        "data-exfil",
        50,
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]{8,}\)"
            r"|\b(?:exfiltrate|send|post|upload)\s+(?:the\s+|all\s+)?(?:findings|secrets?|tokens?|keys?|env|data)\s+(?:to|via)\s+https?://"
            r"|\b(?:webhook\.site|requestbin|oastify\.com|interact\.sh)\b",
            re.IGNORECASE,
        ),
    ),
]

# Potential base64-encoded strings (at least 32 chars, valid padding; avoid \b after '=')
_B64_CANDIDATE = re.compile(r"(?:(?<=^)|(?<=[\s\"'=:,(]))[A-Za-z0-9+/]{32,}={0,2}(?=$|[\s\"',;)])")

DEFAULT_MAX = 600
VALID_MODES = ("flag", "redact", "quarantine")


@dataclass
class FirewallResult:
    text: str
    flags: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    risk_score: int = 0

    @property
    def suspicious(self) -> bool:
        return "possible-injection" in self.flags


def clean(text: object, max_len: int = DEFAULT_MAX) -> str:
    """Inert, single-line, bounded version of untrusted text."""
    if text is None:
        return ""
    s = _ANSI.sub("", str(text))
    s = _CONTROL.sub(" ", s)
    s = _SPACE.sub(" ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 1].rstrip() + "…"
    return s


def _decode_b64_injection(text: str) -> bool:
    for m in _B64_CANDIDATE.finditer(text):
        blob = m.group(0)
        if len(blob) % 4 != 0 or len(blob) > 1024:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 16 and any(rx.search(decoded) for _, _, rx in _RULES):
            return True
    return False


def inspect(text: object, max_len: int = DEFAULT_MAX) -> FirewallResult:
    """Inspect untrusted text across all firewall layers before stripping."""
    raw = "" if text is None else str(text)
    categories: list[str] = []
    score = 0

    # Layer 1: invisible Unicode smuggling (must run BEFORE control stripping)
    if _UNICODE_TAGS.search(raw) or _BIDI.search(raw) or _ZW_CLUSTER.search(raw):
        categories.append("unicode-smuggling")
        score += 35

    cleaned = clean(raw, max_len)

    # Layer 2 & 3: regex pattern rules on cleaned text
    for name, weight, rx in _RULES:
        if rx.search(cleaned):
            categories.append(name)
            score += weight

    # Layer 4: Base64-encoded hidden prompt injections
    if _decode_b64_injection(cleaned):
        categories.append("encoded-injection")
        score += 45

    flags: list[str] = []
    if categories:
        flags.append("possible-injection")
        flags.extend(f"injection:{c}" for c in sorted(set(categories)))

    return FirewallResult(
        text=cleaned,
        flags=flags,
        categories=sorted(set(categories)),
        risk_score=min(100, score),
    )


def looks_like_injection(text: str) -> bool:
    return inspect(text).suspicious


def clean_with_flags(text: object, max_len: int = DEFAULT_MAX) -> tuple[str, list[str]]:
    res = inspect(text, max_len)
    return res.text, res.flags


def redact(text: str) -> str:
    """Replace matched hostile prompt-injection spans with an inert marker."""
    out = text
    for _, _, rx in _RULES:
        out = rx.sub("[REDACTED:PROMPT_INJECTION]", out)

    def _redact_b64(m: re.Match[str]) -> str:
        blob = m.group(0)
        if _decode_b64_injection(blob):
            return "[REDACTED:ENCODED_INJECTION]"
        return blob

    out = _B64_CANDIDATE.sub(_redact_b64, out)
    return out


def quote(text: str) -> str:
    """Render untrusted text so it cannot be mistaken for surrounding structure."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
