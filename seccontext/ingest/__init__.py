"""Readers that turn tool output into ``Item``s. Format is detected from content."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from ..models import Item, norm_severity, severity_from_cvss
from ..sanitize import clean, clean_with_flags

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_PORT = re.compile(r"\bport\s+(\d{1,5})(?:/(?:tcp|udp))?\b", re.IGNORECASE)


def _port_in(text: str) -> int | None:
    m = _PORT.search(text or "")
    return int(m.group(1)) if m and 0 < int(m.group(1)) < 65536 else None


def detect(path: Path) -> str:
    """'secsuite-db' | 'sarif' | 'secsuite-json' | 'secsuite-audit'."""
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head.startswith(b"SQLite format 3"):
        return "secsuite-db"
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    if isinstance(doc, dict) and "runs" in doc and ("$schema" in doc or "version" in doc):
        return "sarif"
    if isinstance(doc, dict) and "audit_date" in doc and "hostname" in doc and isinstance(doc.get("findings"), list):
        return "secsuite-audit"
    if isinstance(doc, dict) and "findings" in doc and "target" in doc:
        return "secsuite-json"
    if isinstance(doc, list) and doc and isinstance(doc[0], dict) and "findings" in doc[0]:
        return "secsuite-json"
    raise ValueError(f"{path}: not a format SecContext reads (SecSuite JSON/DB or SARIF)")


def read(path: Path) -> tuple[str, list[Item]]:
    fmt = detect(path)
    reader = {"secsuite-db": read_secsuite_db, "sarif": read_sarif, "secsuite-json": read_secsuite_json,
              "secsuite-audit": read_secsuite_audit}[fmt]
    return fmt, list(reader(path))


# ── helpers ────────────────────────────────────────────────────────────────
def _text(value: Any, flags: list[str], max_len: int = 600) -> str:
    s, f = clean_with_flags(value, max_len)
    flags.extend(f)
    return s


def _find_cve(*texts: Any) -> str | None:
    for t in texts:
        m = _CVE.search(str(t or ""))
        if m:
            return m.group(0).upper()
    return None


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _float(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _safe_data(data: Any, depth: int = 0) -> Any:
    """Keep structured detail, but every string inside it is cleaned and bounded."""
    if depth > 4:
        return "…"
    if isinstance(data, dict):
        return {clean(k, 80): _safe_data(v, depth + 1) for k, v in list(data.items())[:40]}
    if isinstance(data, list):
        return [_safe_data(v, depth + 1) for v in data[:40]]
    if isinstance(data, (int, float, bool)) or data is None:
        return data
    return clean(data, 300)


# ── SecSuite JSON export (one ScanResult, or a list of them) ───────────────
def read_secsuite_json(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    for result in doc if isinstance(doc, list) else [doc]:
        target = (result.get("target") or {}).get("value")
        module = clean(result.get("module"), 80)
        for f in result.get("findings") or []:
            flags: list[str] = []
            data = f.get("data") or {}
            title = _text(f.get("title"), flags, 200)
            desc = _text(f.get("description"), flags)
            cve = clean(data.get("cve_id"), 30).upper() or _find_cve(title, desc)
            cvss = _float(data.get("cvss_score"))
            sev = norm_severity(f.get("severity"))
            yield Item(
                kind="finding", title=title or "(untitled)", severity=sev,
                source=clean(f.get("source"), 80) or module,
                host=clean(data.get("host") or data.get("ip") or target, 255) or None,
                port=_int(data.get("port")), cve=cve or None, cvss=cvss,
                description=desc, location=clean(data.get("url"), 400) or None,
                data=_safe_data(data), seen_at=f.get("timestamp"), flags=flags,
                provenance={"file": str(path), "module": module, "format": "secsuite-json"},
            )


# ── SecSuite database (orchestrator runs) ──────────────────────────────────
def read_secsuite_db(path: Path) -> Iterator[Item]:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)  # read-only: never touch SecSuite's data
    db.row_factory = sqlite3.Row
    try:
        runs = {r["id"]: dict(r) for r in db.execute("SELECT * FROM runs")}
        for r in db.execute("SELECT * FROM findings"):
            flags: list[str] = []
            run = runs.get(r["run_id"], {})
            service = _text(r["service"], flags, 60)
            version = _text(r["version"], flags, 80)
            cve = (r["cve_id"] or "").upper() or None
            cvss = _float(r["cvss_score"])
            sev = severity_from_cvss(cvss) if cvss else ("medium" if cve else "info")
            exploited = bool(r["already_exploited"])
            if exploited:
                sev, flags = "critical", flags + ["already-exploited"]
            title = f"{cve + ' — ' if cve else ''}{service}{' ' + version if version else ''} on {r['ip']}:{r['port']}"
            yield Item(
                kind="finding", title=title, severity=sev, source="secsuite.orchestrator",
                host=r["ip"], port=r["port"], cve=cve, cvss=cvss,
                description=f"Exploit status: {r['exploit_status']}." + (" Signs of prior compromise were found." if exploited else ""),
                data=_safe_data({"service": service, "version": version, "exploit_status": r["exploit_status"],
                                 "attack_tags": json.loads(r["attack_tags"] or "[]"),
                                 "hunt_evidence": json.loads(r["hunt_evidence"] or "[]")}),
                seen_at=r["created_at"], flags=flags,
                provenance={"file": str(path), "run_id": r["run_id"], "engagement": run.get("engagement_id"),
                            "operator": run.get("operator"), "format": "secsuite-db"},
            )
    finally:
        db.close()


# ── SARIF 2.1 (most scanners can export it) ────────────────────────────────
_SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def read_sarif(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    for run in doc.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool = clean(driver.get("name"), 80) or "sarif"
        rules = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        for res in run.get("results") or []:
            flags: list[str] = []
            rule = rules.get(res.get("ruleId"), {})
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            msg = _text((res.get("message") or {}).get("text"), flags)
            name = _text((rule.get("shortDescription") or {}).get("text") or rule.get("name") or res.get("ruleId"), flags, 200)
            score = _float(props.get("security-severity"))
            sev = severity_from_cvss(score) if score is not None else _SARIF_LEVEL.get(res.get("level") or rule.get("defaultConfiguration", {}).get("level"), "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation") or {}
            uri = clean((loc.get("artifactLocation") or {}).get("uri"), 300)
            line = (loc.get("region") or {}).get("startLine")
            location = f"{uri}:{line}" if uri and line else (uri or None)
            yield Item(
                kind="finding", title=name or "(untitled)", severity=sev, source=tool,
                host=clean(props.get("host"), 255) or None, port=_int(props.get("port")),
                cve=_find_cve(name, msg, res.get("ruleId")), cvss=score, description=msg, location=location,
                data=_safe_data({"rule_id": res.get("ruleId"), "tags": props.get("tags")}), flags=flags,
                provenance={"file": str(path), "tool": tool, "format": "sarif"},
            )


# ── SecSuite host hardening audit (scripts/ubuntu_audit.sh → latest_findings.json) ──
def read_secsuite_audit(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    host = clean(doc.get("hostname"), 255) or None
    for f in doc.get("findings") or []:
        flags: list[str] = []
        msg = _text(f.get("message"), flags, 300)
        fix = _text(f.get("detail"), flags, 400)
        section = clean(f.get("section"), 80)
        yield Item(
            kind="finding", title=msg or "(untitled)", severity=norm_severity(f.get("severity")),
            source="secsuite.host_audit", host=host, cve=_find_cve(msg, fix), port=_port_in(msg),
            description=fix, data={"section": section, "os": clean(doc.get("os"), 80),
                                   "kernel": clean(doc.get("kernel"), 80)},
            seen_at=doc.get("audit_date"), flags=flags,
            provenance={"file": str(path), "format": "secsuite-audit", "section": section},
        )


def raw_records_json(path: Path) -> str:
    """The SecSuite database's records as JSON — the honest "raw" size for savings."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        out = {t: [dict(r) for r in db.execute(f"SELECT * FROM {t}")]
               for t in ("runs", "findings", "entities", "remediations")}
    finally:
        db.close()
    return json.dumps(out, indent=2, default=str)
