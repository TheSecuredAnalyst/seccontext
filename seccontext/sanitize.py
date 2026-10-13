"""Make attacker-influenced text safe to put in front of a language model.

Scanner output carries text the scanned systems control: HTTP titles, banners,
TLS subjects, page bodies, error messages. Anything in there can be written to
look like an instruction to an AI ("ignore previous instructions..."). This
module does three things to every such field before it is stored:

1. strips control characters and ANSI escapes, collapses whitespace;
2. truncates to a bounded length;
3. flags text that looks like it is addressing a model, so the item carries a
   visible ``possible-injection`` flag.

At render time untrusted fields are always quoted and labelled as data (see
``packer.py``). Sanitising does not make text trustworthy; it makes it inert
and visible.
"""

from __future__ import annotations

import re

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")
_SPACE = re.compile(r"\s+")

# Phrases that address a model rather than describe a system. Deliberately
# broad: a false positive costs a flag, a miss costs trust.
_INJECTION = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|context)"
    r"|you\s+are\s+now\b"
    r"|\b(system|assistant|developer)\s*(prompt|message)?\s*:"
    r"|<\s*/?\s*(system|assistant|instructions?|tool_call|function_call)\b"
    r"|\[\s*(INST|SYS)\s*\]"
    r"|\bnew\s+instructions?\b"
    r"|\bdo\s+not\s+(tell|inform|report)\b"
    r"|\b(call|use|invoke|run)\s+the\s+\w+\s+tool\b",
    re.IGNORECASE,
)

DEFAULT_MAX = 600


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


def looks_like_injection(text: str) -> bool:
    return bool(_INJECTION.search(text or ""))


def clean_with_flags(text: object, max_len: int = DEFAULT_MAX) -> tuple[str, list[str]]:
    s = clean(text, max_len)
    return s, (["possible-injection"] if looks_like_injection(s) else [])


def quote(text: str) -> str:
    """Render untrusted text so it cannot be mistaken for surrounding structure."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
