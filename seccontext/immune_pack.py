"""Signed declarative Immune Rule Packs for SecContext.

SecContext evolves safely by synthesizing and hot-loading *declarative* JSON
rule packs (never arbitrary eval/exec code). Every pack carries a SHA-256
content digest verified on load.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .store import DEFAULT_DB

DEFAULT_PACK_DIR = DEFAULT_DB.parent / "immune_packs"


@dataclass
class DynamicRule:
    rule_id: str
    category: str
    weight: int
    pattern: re.Pattern[str]
    raw_pattern: str
    description: str = ""


def _canonical_digest(payload: dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def save_pack(
    rules: list[dict[str, Any]],
    path: Path,
    *,
    pack_id: str = "evolved-local",
    version: int = 1,
    notes: str = "",
) -> Path:
    """Persist a SHA-256-sealed declarative immune rule pack."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "pack_id": pack_id,
        "version": version,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "notes": notes,
        "rules": rules,
    }
    payload["sha256"] = _canonical_digest(payload)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_pack(path: Path) -> list[DynamicRule]:
    """Load and cryptographically verify a declarative immune rule pack."""
    if not path.is_file():
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    expected = str(payload.get("sha256") or "")
    actual = _canonical_digest(payload)
    if not expected or expected != actual:
        raise ValueError(f"Immune pack integrity check failed for {path} (tampered or unsigned)")

    compiled: list[DynamicRule] = []
    for r in payload.get("rules") or []:
        pat = str(r.get("pattern") or "")
        if not pat or len(pat) > 400:
            continue
        try:
            rx = re.compile(pat, re.IGNORECASE)
        except re.error:
            continue
        compiled.append(
            DynamicRule(
                rule_id=str(r.get("id") or "DYN"),
                category=str(r.get("category") or "evolved-rule"),
                weight=max(10, min(int(r.get("weight") or 40), 80)),
                pattern=rx,
                raw_pattern=pat,
                description=str(r.get("description") or ""),
            )
        )
    return compiled


def load_all_packs(pack_dir: Path = DEFAULT_PACK_DIR) -> tuple[list[DynamicRule], list[str]]:
    """Load all valid signed immune packs from `pack_dir`. Returns (rules, errors)."""
    if not pack_dir.is_dir():
        return [], []
    rules: list[DynamicRule] = []
    errors: list[str] = []
    for fp in sorted(pack_dir.glob("*.json")):
        try:
            rules.extend(load_pack(fp))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{fp.name}: {exc}")
    return rules, errors
