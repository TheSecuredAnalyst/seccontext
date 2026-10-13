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
    """'secsuite-db' | 'sarif' | 'secsuite-json' | 'secsuite-audit' | 'secsuite-vuln'."""
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head.startswith(b"SQLite format 3"):
        return "secsuite-db"
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    if isinstance(doc, dict) and "runs" in doc and ("$schema" in doc or "version" in doc):
        return "sarif"
    if isinstance(doc, dict) and "scan_date" in doc and isinstance(doc.get("results"), list) and "total_services" in doc:
        return "secsuite-vuln"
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
              "secsuite-audit": read_secsuite_audit, "secsuite-vuln": read_secsuite_vuln}[fmt]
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


# ── SecSuite network vulnerability scan (`secsuite vuln scan` → vuln_report.json) ──
_VERSION = re.compile(r"\d+(?:\.\d+)+(?:p\d+)?")
_UPPER_BOUND = re.compile(
    r"(?:before|prior to|through|up to|<=?)\s*(?:version\s*)?v?(\d+(?:\.\d+)+)"
    r"|v?(\d+(?:\.\d+)+)\s*(?:and|or)\s*(?:earlier|below|lower|prior(?!\s+to))",
    re.IGNORECASE)


def _vtuple(v: str) -> tuple[int, ...]:
    # "9.6p1" -> (9, 6, 0, 1): OpenSSH's portable patch sorts after 9.6.0.
    base, _, patch = v.partition("p")
    parts = [int(x) for x in base.split(".")]
    while len(parts) < 3:
        parts.append(0)
    parts.append(int(patch) if patch.isdigit() else 0)
    return tuple(parts)


def _precise(v: str) -> bool:
    """Enough version detail to compare: x.y.z, or x.y with a patch level (9.6p1)."""
    return v.count(".") >= 2 or "p" in v


def cve_match_doubts(cve_text: str, product: str, name: str, version: str) -> list[str]:
    """Why a keyword-matched CVE probably does not apply. Empty list = no doubt.

    Keyword CVE lookups match loosely: an SSO product's CVE "matches" nginx
    because its text mentions nginx. Two signals catch most of that:

    * NVD descriptions lead with the affected product. If the matched product
      is not named in the opening words, the CVE is about something else.
    * Every affected version the text names is older than the version found.
    Items are flagged, never dropped: the model is told to verify them.
    """
    doubts = []
    terms = {t for t in re.split(r"[\s/_()-]+", f"{product} {name}".lower()) if len(t) >= 4}
    text = cve_text.lower()
    # "Authelia is a ...", "DBHub is a ...": the CVE opens by defining another product.
    defines = re.match(r"^\W*([\w.+-]+(?:\s+[\w.+-]+){0,3})\s+(?:is|are)\s+(?:a|an|the)\b", text)
    # Oracle's fixed wording names the exact component: "Vulnerability in the MySQL
    # Shell product of Oracle MySQL". For a detected server only "<X> Server" fits.
    oracle = re.search(r"vulnerability in the (.+?) product of oracle", text)
    # "... identified in Pulpcore when deployed with Gunicorn ...": the subject of
    # "in <X>" is the vulnerable product; our product only appears as the thing it
    # is "deployed with" / "used with" / "running on" — i.e. the environment.
    subject = re.search(r"\b(?:identified in|vulnerability in|flaw in|issue in|bug in|found in)\s+"
                        r"([\w.+-]+(?:\s+[\w.+-]+){0,2}?)\s+"
                        r"(?:when|while|if)?\s*(?:deployed|used|running|combined|together|in conjunction)\b", text)
    if terms and defines and not any(t in defines.group(1) for t in terms):
        doubts.append("likely-mismatch")
    elif terms and subject and not any(t in subject.group(1) for t in terms):
        doubts.append("likely-mismatch")
    elif oracle and any(t in oracle.group(1) for t in terms) and \
            set(oracle.group(1).split()) - terms - {"server"}:
        doubts.append("likely-mismatch")
    # "...shipped ... in the nginx container": the product is only a part of the
    # vulnerable thing (its container, image, plugin, module), not the subject.
    elif terms and any(re.search(rf"\b{re.escape(t)}\s+(?:container|image|docker image|plugin|module|"
                                 rf"extension|integration|add-?on)\b", text) for t in terms) and \
            not any(t in " ".join(text.split()[:3]) for t in terms):
        doubts.append("likely-mismatch")
    # Otherwise the product should be named early. Twenty words keeps real CVEs
    # that open with the bug ("Due to failure in validating ... CUPS ...").
    elif terms and not any(t in " ".join(text.split()[:20]) for t in terms):
        doubts.append("likely-mismatch")
    found = _VERSION.search(version or "")
    # Only compare a precise version ("2.4" vs "before 2.4.6" can't be decided).
    if found and _precise(found.group(0)):
        mine = _vtuple(found.group(0))
        # Bounds from a higher major line belong to another product line
        # (MariaDB 10.x listed in a MySQL 5.x CVE), so they say nothing here.
        bounds = [_vtuple(m.group(1) or m.group(2)) for m in _UPPER_BOUND.finditer(cve_text)]
        bounds = [b for b in bounds if b[0] <= mine[0]]
        if bounds and all(mine > b for b in bounds):
            doubts.append("likely-not-affected")
    return doubts


def read_secsuite_vuln(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    for r in doc.get("results") or []:
        host = clean(r.get("target_ip"), 255) or None
        port = _int(r.get("port"))
        name = clean(r.get("name"), 60)
        product = clean(r.get("product"), 80)
        version = clean(r.get("version"), 60)
        svc_flags: list[str] = []
        extra = _text(r.get("extrainfo"), svc_flags, 200)
        label = " ".join(x for x in (product or name, version) if x) or "unknown service"
        prov = {"file": str(path), "format": "secsuite-vuln"}
        service_data = {"service": name, "product": product, "version": version, "protocol": r.get("protocol")}

        yield Item(
            kind="finding", title=f"Open {r.get('protocol') or 'tcp'}/{port}: {label}", severity="info",
            source="osint.port_scan", host=host, port=port, description=extra,
            data=service_data, seen_at=r.get("timestamp"), flags=svc_flags, provenance=prov,
        )
        for c in r.get("cve_details") or []:
            flags: list[str] = []
            cve = clean(c.get("id"), 30).upper() or None
            desc = _text(c.get("description"), flags, 500)
            cvss = _float(c.get("cvss_score"))
            flags += cve_match_doubts(desc, product, name, version)
            yield Item(
                kind="finding", title=f"{cve} — {label} on {host}:{port}", severity=norm_severity(c.get("severity"))
                if c.get("severity") else severity_from_cvss(cvss),
                source="vulnscan.cve_lookup", host=host, port=port, cve=cve, cvss=cvss, description=desc,
                data={**service_data, "cve_id": cve, "cvss_score": cvss}, seen_at=r.get("timestamp"),
                flags=flags, provenance=prov,
            )
