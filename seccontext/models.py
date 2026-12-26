"""The one record type everything is normalised into."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = worse


def norm_severity(value: Any) -> str:
    """Map the many ways tools spell severity onto five levels."""
    v = str(value or "").strip().lower()
    aliases = {
        "crit": "critical", "error": "high", "warning": "medium", "warn": "medium",
        "moderate": "medium", "note": "low", "informational": "info", "information": "info",
        "none": "info", "unknown": "info", "": "info",
    }
    v = aliases.get(v, v)
    return v if v in SEVERITY_RANK else "info"


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


@dataclass
class Item:
    """A finding, from any tool, in one shape.

    Text fields that came from the scanned systems (banners, titles, page
    content, rule messages) are attacker-influenced: they are sanitised on
    ingest and always rendered as quoted data, never as instructions.
    """

    kind: str                      # finding | correlation
    title: str
    severity: str = "info"
    source: str = ""               # tool/module that produced it
    host: str | None = None        # ip or hostname the finding is about
    port: int | None = None
    cve: str | None = None
    cvss: float | None = None
    description: str = ""
    location: str | None = None    # url, file:line, etc.
    data: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)   # file, run_id, module, chain
    seen_at: str | None = None
    flags: list[str] = field(default_factory=list)              # e.g. "possible-injection", "cisa-kev"
    workspace: str = "default"

    def key(self) -> str:
        """Composite de-duplication key.

        Titles and scores drift between scans and tools, so the key is built
        from what identifies the *issue*: where it is and what it is.
        """
        what = (self.cve or _norm_title(self.title)).lower()
        parts = [self.kind, (self.host or "").lower(), str(self.port or ""), what, (self.location or "").lower()]
        if self.workspace and self.workspace != "default":
            parts.insert(0, f"ws:{self.workspace.lower()}")
        return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


def _norm_title(title: str) -> str:
    """Case and whitespace only. Numbers stay: "port 8000" and "port 8001" are
    different issues, and merging them would hide one from the model."""
    return re.sub(r"\s+", " ", title.strip())
