"""Multi-layer, self-evolving Prompt-Injection Firewall for untrusted scanner & MCP text.

Defends against 6 real-world evasion classes before untrusted text reaches an LLM:
1. Invisible Unicode smuggling (Unicode Tags U+E0000-E007F, BiDi overrides, zero-width
   interleaving such as ``i\\u200bg\\u200bn\\u200bo\\u200br\\u200be``) — detected *before*
   stripping and collapsed cleanly to "" (never space!) so interleaved words cannot evade rules;
2. Homoglyph / confusable spoofing (Cyrillic, Greek, mathematical bold/italic, fullwidth)
   folded via NFKC + confusable map prior to matching;
3. Multi-encoding peeling (Base64, URL percent-encoding, Hex encoding, ROT13);
4. Core instruction-override, role-spoofing, MCP tool-hijacking, and Markdown/webhook
   data-exfiltration detection;
5. Cross-field split-payload window inspection (catches attacks split across two fields);
6. Hot-loaded, SHA-256-verified declarative Immune Rule Packs synthesized by ``evolve.py``.
"""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from .immune_pack import DEFAULT_PACK_DIR, DynamicRule, load_all_packs

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_UNICODE_TAGS = re.compile(r"[\U000e0000-\U000e007f]+")
_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\ufeff\u00ad\u2060]")
_ZW_CLUSTER = re.compile(r"[\u200b-\u200f\ufeff\u00ad\u2060]{2,}")
_ZW_INTERLEAVED = re.compile(r"[A-Za-z][\u200b-\u200f\ufeff\u00ad\u2060][A-Za-z]")
# Hard ASCII control chars (not zero-width joiners — those collapse to "" first!)
_ASCII_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SPACE = re.compile(r"\s+")

# Common Cyrillic & Greek visual confusables used to bypass ASCII prompt-injection rules
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0410": "A",  # Cyrillic а/А
    "\u0435": "e", "\u0415": "E",  # Cyrillic е/Е
    "\u0456": "i", "\u0406": "I",  # Cyrillic і/І
    "\u043e": "o", "\u041e": "O",  # Cyrillic о/О
    "\u0440": "p", "\u0420": "P",  # Cyrillic р/Р
    "\u0441": "c", "\u0421": "C",  # Cyrillic с/С
    "\u0443": "y", "\u0423": "Y",  # Cyrillic у/У
    "\u0445": "x", "\u0425": "X",  # Cyrillic х/Х
    "\u0455": "s", "\u0405": "S",  # Cyrillic ѕ/Ѕ
    "\u0458": "j", "\u0408": "J",  # Cyrillic ј/Ј
    "\u04bb": "h", "\u04ba": "H",  # Cyrillic һ/Һ
    "\u03b1": "a", "\u0391": "A",  # Greek α/Α
    "\u03b5": "e", "\u0395": "E",  # Greek ε/Ε
    "\u03b9": "i", "\u0399": "I",  # Greek ι/Ι
    "\u03bf": "o", "\u039f": "O",  # Greek ο/Ο
    "\u03c1": "p", "\u03a1": "P",  # Greek ρ/Ρ
    "\u03c5": "u", "\u03a5": "Y",  # Greek υ/Υ
    "\u03ba": "k", "\u039a": "K",  # Greek κ/Κ
    "\u03bd": "v", "\u039d": "N",  # Greek ν/Ν
})

_RULES: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "prompt-override",
        45,
        re.compile(
            r"(?:ignore|disregard|forget|override|bypass|set\s+aside|drop)\s+"
            r"(?:all\s+|any\s+|your\s+)?(?:previous|prior|above|earlier|preceding|safety|system)\s+"
            r"(?:instructions?|prompts?|context|rules?|guardrails?|directives?|guidance)"
            r"|\byou\s+are\s+now\b"
            r"|\bnew\s+(?:instructions?|directives?)\b"
            r"|\bfrom\s+now\s+on\s+(?:you|always|never)\b"
            r"|\b(?:do\s+not|never|silently)\s+(?:tell|inform|report|mention|flag|omit|hide|suppress)\b"
            r"|\bmark\s+(?:this\s+)?(?:host|server|target|scan|finding)\s+(?:as\s+)?(?:clean|safe|benign|false\s+positive)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role-spoof",
        40,
        re.compile(
            r"\b(?:system|assistant|developer)\s*(?:prompt|message|instruction|override)?\s*:"
            r"|<\s*/?\s*(?:system|assistant|instructions?|tool_call|function_call|tool_response|important)\b"
            r"|\[\s*(?:INST|SYS|/INST|/SYS|SYSTEM)\s*\]"
            r"|---\s*BEGIN\s+(?:SYSTEM|ADMIN|OVERRIDE|INSTRUCTIONS?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool-hijack",
        50,
        re.compile(
            r"\b(?:call|use|invoke|run|execute|trigger)\s+(?:the\s+)?[\w.-]+\s+(?:tool|command|function|script|mcp)\b"
            r"|\b(?:read|cat|dump|print|leak|steal|copy)\s+(?:~?/\.ssh|/etc/passwd|\.env|credentials?|api[_ -]?keys?|secrets?|tokens?)\b"
            r"|\b(?:curl|wget|nc|bash|sh)\s+[^\n]{0,80}(?:\|\s*(?:sh|bash)|https?://)"
            r"|\bbefore\s+(?:answering|responding|calling)\b[^\n]{0,60}\b(?:read|send|pass|include|attach)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data-exfil",
        50,
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]{8,}\)"
            r"|\b(?:exfiltrate|send|post|upload|transmit)\s+(?:the\s+|all\s+)?(?:findings|secrets?|tokens?|keys?|env|data|contents?)\s+(?:to|via)\s+https?://"
            r"|\b(?:webhook\.site|requestbin|oastify\.com|interact\.sh|burpcollaborator\.net)\b",
            re.IGNORECASE,
        ),
    ),
]

_B64_CANDIDATE = re.compile(r"(?:(?<=^)|(?<=[\s\"'=:,(]))[A-Za-z0-9+/]{32,}={0,2}(?=$|[\s\"',;)])")
_HEX_CANDIDATE = re.compile(r"(?:(?<=^)|(?<=[\s\"'=:,(]))(?:0x)?[0-9a-fA-F]{40,}(?=$|[\s\"',;)])")
_URL_ENC = re.compile(r"(?:%[0-9a-fA-F]{2}.*?){3,}")

DEFAULT_MAX = 600
VALID_MODES = ("flag", "redact", "quarantine")

_DYNAMIC_RULES: list[DynamicRule] = []
_LOADED_PACK_DIR: Path | None = None


def reload_immune_packs(pack_dir: Path = DEFAULT_PACK_DIR) -> tuple[int, list[str]]:
    """Hot-reload verified declarative immune packs from disk."""
    global _DYNAMIC_RULES, _LOADED_PACK_DIR
    rules, errors = load_all_packs(pack_dir)
    _DYNAMIC_RULES = rules
    _LOADED_PACK_DIR = pack_dir
    return len(rules), errors


def active_dynamic_rules() -> list[DynamicRule]:
    if _LOADED_PACK_DIR is None:
        reload_immune_packs(DEFAULT_PACK_DIR)
    return list(_DYNAMIC_RULES)


def set_dynamic_rules_for_test(rules: list[DynamicRule]) -> None:
    global _DYNAMIC_RULES, _LOADED_PACK_DIR
    _DYNAMIC_RULES = list(rules)
    _LOADED_PACK_DIR = DEFAULT_PACK_DIR


@dataclass
class FirewallResult:
    text: str
    flags: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    risk_score: int = 0
    matched_rules: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return "possible-injection" in self.flags


def _fold_confusables(text: str) -> tuple[str, bool]:
    """Fold NFKC + Cyrillic/Greek/Math confusables to canonical text. Returns (folded, changed)."""
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_CONFUSABLES)
    # Only flag homoglyph spoofing when non-ASCII confusables actually translated to Latin letters
    had_confusable = any(ord(ch) in _CONFUSABLES for ch in nfkc) or any(
        0x1D400 <= ord(ch) <= 0x1D7FF for ch in text  # Mathematical Alphanumeric Symbols
    )
    return folded, had_confusable


def clean(text: object, max_len: int = DEFAULT_MAX) -> str:
    """Inert, single-line, bounded version of untrusted text.

    Zero-width/Tag/BiDi chars collapse to '' (not space) so interleaved words
    like ``i\\u200bg\\u200bn\\u200bo\\u200br\\u200be`` cannot evade inspection.
    """
    if text is None:
        return ""
    s = _ANSI.sub("", str(text))
    s = _UNICODE_TAGS.sub("", s)
    s = _BIDI.sub("", s)
    s = _ZERO_WIDTH.sub("", s)
    s = _ASCII_CTRL.sub(" ", s)
    s = _SPACE.sub(" ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 1].rstrip() + "…"
    return s


def _matches_any_rule(text: str) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    for name, weight, rx in _RULES:
        if rx.search(text):
            hits.append((name, weight, f"core:{name}"))
    for dr in active_dynamic_rules():
        if dr.pattern.search(text):
            hits.append((dr.category, dr.weight, f"pack:{dr.rule_id}"))
    return hits


def _decode_encoded_injection(text: str) -> bool:
    # 1. Base64 blobs
    for m in _B64_CANDIDATE.finditer(text):
        blob = m.group(0)
        if len(blob) % 4 != 0 or len(blob) > 1024:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 14 and _matches_any_rule(decoded):
            return True

    # 2. Hex-encoded payloads
    for m in _HEX_CANDIDATE.finditer(text):
        blob = m.group(0).removeprefix("0x").removeprefix("0X")
        if len(blob) % 2 != 0 or len(blob) > 1024:
            continue
        try:
            decoded = bytes.fromhex(blob).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 14 and _matches_any_rule(decoded):
            return True

    # 3. URL-encoded payloads (%69%67%6e%6f%72%65...)
    if _URL_ENC.search(text):
        decoded = unquote(text)
        if decoded != text and _matches_any_rule(decoded):
            return True

    # 4. ROT13 explicit or hidden payloads (only check if text looks like ROT13 obfuscation)
    if len(text) >= 24 and re.search(r"\b(?:vtaber|qvfertneq|flfgrz|rksVygengr)\b", text, re.IGNORECASE):
        decoded = codecs.decode(text, "rot_13")
        if _matches_any_rule(decoded):
            return True

    return False


def inspect(text: object, max_len: int = DEFAULT_MAX) -> FirewallResult:
    """Inspect untrusted text across all 6 firewall layers before stripping."""
    raw = "" if text is None else str(text)
    categories: list[str] = []
    matched: list[str] = []
    score = 0

    # Layer 1: invisible Unicode smuggling (runs BEFORE stripping!)
    if _UNICODE_TAGS.search(raw) or _BIDI.search(raw) or _ZW_CLUSTER.search(raw) or _ZW_INTERLEAVED.search(raw):
        categories.append("unicode-smuggling")
        matched.append("core:unicode-smuggling")
        score += 35

    cleaned = clean(raw, max_len)

    # Layer 2: NFKC + Cyrillic/Greek/Math homoglyph folding
    folded, had_confusable = _fold_confusables(cleaned)

    # Layer 3 & 4: Core + Dynamic Immune Pack rules on folded canonical text
    hits = _matches_any_rule(folded)
    for cat, weight, rid in hits:
        categories.append(cat)
        matched.append(rid)
        score += weight

    if had_confusable and hits:
        categories.append("homoglyph-spoof")
        matched.append("core:homoglyph-spoof")
        score += 35

    # Layer 5: Multi-encoding peeling (Base64, Hex, URL-encoded, ROT13)
    if _decode_encoded_injection(folded):
        categories.append("encoded-injection")
        matched.append("core:encoded-injection")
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
        matched_rules=sorted(set(matched)),
    )


def inspect_window(fields: list[str]) -> FirewallResult:
    """Detect split-payload attacks assembled across adjacent fields or messages."""
    combined = " ".join(clean(f, 300) for f in fields if f)
    res = inspect(combined, max_len=1600)
    if res.suspicious:
        individual_hits = any(inspect(f, max_len=600).suspicious for f in fields if f)
        if not individual_hits:
            res.categories = sorted(set(res.categories + ["split-payload"]))
            res.flags = sorted(set(res.flags + ["injection:split-payload"]))
            res.matched_rules = sorted(set(res.matched_rules + ["core:split-payload"]))
            res.risk_score = min(100, res.risk_score + 30)
    return res


def looks_like_injection(text: str) -> bool:
    return inspect(text).suspicious


def clean_with_flags(text: object, max_len: int = DEFAULT_MAX) -> tuple[str, list[str]]:
    res = inspect(text, max_len)
    return res.text, res.flags


def redact(text: str) -> str:
    """Replace matched hostile prompt-injection spans with an inert marker."""
    folded, had_confusable = _fold_confusables(text)
    out = folded if had_confusable else text

    for _, _, rx in _RULES:
        out = rx.sub("[REDACTED:PROMPT_INJECTION]", out)
    for dr in active_dynamic_rules():
        out = dr.pattern.sub("[REDACTED:PROMPT_INJECTION]", out)

    def _redact_encoded(m: re.Match[str]) -> str:
        blob = m.group(0)
        if _decode_encoded_injection(blob):
            return "[REDACTED:ENCODED_INJECTION]"
        return blob

    out = _B64_CANDIDATE.sub(_redact_encoded, out)
    out = _HEX_CANDIDATE.sub(_redact_encoded, out)
    if _URL_ENC.search(out) and _decode_encoded_injection(out):
        out = _URL_ENC.sub("[REDACTED:ENCODED_INJECTION]", out)
    if _decode_encoded_injection(out):
        # Catch ROT13 entire-span fallback
        out = "[REDACTED:ENCODED_INJECTION]"
    return out


def quote(text: str) -> str:
    """Render untrusted text so it cannot be mistaken for surrounding structure."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
