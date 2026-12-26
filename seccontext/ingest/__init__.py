"""Readers that turn scanner output into normalised ``Item``s.

Format is auto-detected from content (never trusted from file extension alone).
Supported formats:
- ``trivy-json``    Trivy container/filesystem/k8s JSON (vulns, misconfigs, secrets)
- ``nuclei-jsonl``  Nuclei JSONL or JSON array exports
- ``nmap-xml``      Nmap ``-oX`` XML (open ports, banners, NSE script findings)
- ``semgrep-json``  Semgrep ``--json`` SAST output
- ``nessus-xml``    Tenable Nessus ``.nessus`` XML
- ``snyk-json``     Snyk ``test --json`` dependency & code output
- ``sarif``         SARIF 2.1 (CodeQL, Checkov, Gitleaks, Bandit, GitHub Code Scanning)
- ``secsuite-db`` / ``secsuite-json`` / ``secsuite-audit`` / ``secsuite-vuln``
"""

from __future__ import annotations

import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator

from ..models import Item, norm_severity, severity_from_cvss
from ..sanitize import clean, clean_with_flags

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_PORT = re.compile(r"\bport\s+(\d{1,5})(?:/(?:tcp|udp))?\b", re.IGNORECASE)
_SCAN_EXTENSIONS = {".json", ".jsonl", ".sarif", ".xml", ".nessus", ".db"}


def _port_in(text: str) -> int | None:
    m = _PORT.search(text or "")
    return int(m.group(1)) if m and 0 < int(m.group(1)) < 65536 else None


def iter_files(paths: list[Path | str]) -> list[Path]:
    """Expand files and directories into an ordered list of candidate scan files."""
    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in _SCAN_EXTENSIONS:
                    out.append(child)
        else:
            out.append(p)
    return out


def _is_nuclei_obj(obj: Any) -> bool:
    return isinstance(obj, dict) and "template-id" in obj and isinstance(obj.get("info"), dict)


def detect(path: Path) -> str:
    """Detect format from file header/content."""
    with open(path, "rb") as fh:
        head = fh.read(512)
    if head.startswith(b"SQLite format 3"):
        return "secsuite-db"

    stripped = head.lstrip()
    if stripped.startswith(b"<"):
        probe = stripped.decode("utf-8", errors="replace")
        if "<NessusClientData" in probe:
            return "nessus-xml"
        if "<nmaprun" in probe:
            return "nmap-xml"
        # Scan a bit deeper in case of XML comments/DTD before root element
        full_head = Path(path).read_text(encoding="utf-8", errors="replace")[:4096]
        if "<NessusClientData" in full_head:
            return "nessus-xml"
        if "<nmaprun" in full_head:
            return "nmap-xml"
        raise ValueError(f"{path}: unsupported XML format (expected Nmap XML or Nessus .nessus)")

    raw_text = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        doc = json.loads(raw_text)
    except json.JSONDecodeError:
        # Try JSONL (e.g. Nuclei JSONL)
        first_line = next((ln.strip() for ln in raw_text.splitlines() if ln.strip()), "")
        if first_line:
            try:
                first_obj = json.loads(first_line)
                if _is_nuclei_obj(first_obj):
                    return "nuclei-jsonl"
            except json.JSONDecodeError:
                pass
        raise ValueError(f"{path}: not valid JSON, JSONL, XML, or SQLite")

    if isinstance(doc, dict):
        if "runs" in doc and ("$schema" in doc or "version" in doc):
            return "sarif"
        if "Results" in doc and isinstance(doc.get("Results"), list) and ("ArtifactName" in doc or "SchemaVersion" in doc):
            return "trivy-json"
        if "results" in doc and isinstance(doc.get("results"), list) and ("version" in doc or "errors" in doc) and (
            not doc["results"] or (isinstance(doc["results"][0], dict) and "check_id" in doc["results"][0])
        ):
            if "scan_date" not in doc and "total_services" not in doc:
                return "semgrep-json"
        if "vulnerabilities" in doc and isinstance(doc.get("vulnerabilities"), list) and (
            "packageManager" in doc or "projectName" in doc or "ok" in doc
        ):
            return "snyk-json"
        if _is_nuclei_obj(doc):
            return "nuclei-jsonl"
        if "scan_date" in doc and isinstance(doc.get("results"), list) and "total_services" in doc:
            return "secsuite-vuln"
        if "audit_date" in doc and "hostname" in doc and isinstance(doc.get("findings"), list):
            return "secsuite-audit"
        if "findings" in doc and "target" in doc:
            return "secsuite-json"
    elif isinstance(doc, list) and doc:
        if _is_nuclei_obj(doc[0]):
            return "nuclei-jsonl"
        if isinstance(doc[0], dict) and "vulnerabilities" in doc[0] and "projectName" in doc[0]:
            return "snyk-json"
        if isinstance(doc[0], dict) and "findings" in doc[0]:
            return "secsuite-json"

    raise ValueError(
        f"{path}: unsupported format (supported: Trivy, Nuclei, Nmap XML, Semgrep, Nessus, Snyk, SARIF, SecSuite)"
    )


def read(path: Path) -> tuple[str, list[Item]]:
    fmt = detect(path)
    reader = {
        "secsuite-db": read_secsuite_db,
        "sarif": read_sarif,
        "secsuite-json": read_secsuite_json,
        "secsuite-audit": read_secsuite_audit,
        "secsuite-vuln": read_secsuite_vuln,
        "trivy-json": read_trivy_json,
        "nuclei-jsonl": read_nuclei_jsonl,
        "nmap-xml": read_nmap_xml,
        "semgrep-json": read_semgrep_json,
        "nessus-xml": read_nessus_xml,
        "snyk-json": read_snyk_json,
    }[fmt]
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


# ── Trivy JSON (containers, filesystem, IaC, secrets) ──────────────────────
def _trivy_cvss(cvss_map: Any) -> float | None:
    if not isinstance(cvss_map, dict):
        return None
    scores = []
    for v in cvss_map.values():
        if isinstance(v, dict):
            s = _float(v.get("V3Score") or v.get("V2Score"))
            if s is not None:
                scores.append(s)
    return max(scores) if scores else None


def read_trivy_json(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    artifact = clean(doc.get("ArtifactName"), 200) or None
    prov = {"file": str(path), "format": "trivy-json", "artifact": artifact}

    for res in doc.get("Results") or []:
        target = clean(res.get("Target"), 255) or artifact
        for v in res.get("Vulnerabilities") or []:
            flags: list[str] = []
            vid = clean(v.get("VulnerabilityID"), 40).upper()
            pkg = clean(v.get("PkgName"), 80)
            inst = clean(v.get("InstalledVersion"), 60)
            fixed = clean(v.get("FixedVersion"), 60)
            title = _text(v.get("Title") or f"{vid} in {pkg} {inst}", flags, 200)
            desc = _text(v.get("Description"), flags)
            cvss = _trivy_cvss(v.get("CVSS"))
            sev = norm_severity(v.get("Severity"))
            yield Item(
                kind="finding",
                title=f"{vid} — {pkg} {inst}: {title}" if vid and vid not in title else title,
                severity=sev,
                source="trivy.vuln",
                host=artifact,
                cve=vid if vid.startswith("CVE-") else _find_cve(vid, title, desc),
                cvss=cvss,
                description=desc + (f" Fixed in: {fixed}." if fixed else ""),
                location=f"{target}:{pkg}@{inst}" if target and pkg else (target or pkg),
                data=_safe_data({"package": pkg, "installed": inst, "fixed": fixed, "target": target}),
                flags=flags,
                provenance=prov,
            )

        for m in res.get("Misconfigurations") or []:
            if str(m.get("Status") or "").upper() == "PASS":
                continue
            flags = []
            mid = clean(m.get("ID") or m.get("AVDID"), 40)
            title = _text(m.get("Title") or mid, flags, 200)
            desc = _text(m.get("Message") or m.get("Description"), flags)
            resolution = _text(m.get("Resolution"), flags, 240)
            yield Item(
                kind="finding",
                title=f"{mid}: {title}" if mid and mid not in title else title,
                severity=norm_severity(m.get("Severity")),
                source="trivy.misconfig",
                host=artifact,
                description=(desc + (f" Fix: {resolution}" if resolution else "")).strip(),
                location=target,
                data=_safe_data({"id": mid, "type": m.get("Type")}),
                flags=flags,
                provenance=prov,
            )

        for sec in res.get("Secrets") or []:
            flags = ["secret-exposure"]
            rule_id = clean(sec.get("RuleID"), 80)
            title = _text(sec.get("Title") or f"Hardcoded secret ({rule_id})", flags, 200)
            line = _int(sec.get("StartLine"))
            loc = f"{target}:{line}" if target and line else target
            yield Item(
                kind="finding",
                title=title,
                severity=norm_severity(sec.get("Severity") or "critical"),
                source="trivy.secret",
                host=artifact,
                description=f"Exposed secret detected ({rule_id}). Match redacted for safety.",
                location=loc,
                data=_safe_data({"rule_id": rule_id, "category": sec.get("Category")}),
                flags=flags,
                provenance=prov,
            )


# ── Nuclei JSONL / JSON array ──────────────────────────────────────────────
def read_nuclei_jsonl(path: Path) -> Iterator[Item]:
    raw_text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    if not raw_text:
        return
    try:
        parsed = json.loads(raw_text)
        records = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        records = []
        for ln in raw_text.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                records.append(json.loads(ln))
            except json.JSONDecodeError:
                continue

    for r in records:
        if not isinstance(r, dict):
            continue
        flags: list[str] = []
        info = r.get("info") or {}
        cls = info.get("classification") or {}
        tid = clean(r.get("template-id"), 80)
        name = _text(info.get("name") or tid, flags, 200)
        desc = _text(info.get("description") or r.get("matcher-name") or "", flags)
        # Attacker-controlled extracted values / curl response snippets must be inspected!
        extracted = r.get("extracted-results") or []
        if extracted:
            snippet = _text(" ".join(str(x) for x in extracted[:5]), flags, 240)
            desc = (desc + f" Extracted: {snippet}").strip()
        host = clean(r.get("ip") or r.get("host"), 255) or None
        port = _int(r.get("port"))
        matched_at = clean(r.get("matched-at"), 400) or None
        cve_ids = cls.get("cve-id") or []
        cve = (clean(cve_ids[0], 30).upper() if isinstance(cve_ids, list) and cve_ids else None) or _find_cve(
            tid, name, desc
        )
        cvss = _float(cls.get("cvss-score"))
        sev = norm_severity(info.get("severity"))
        yield Item(
            kind="finding",
            title=name or tid or "(untitled)",
            severity=sev,
            source=f"nuclei:{tid}" if tid else "nuclei",
            host=host,
            port=port,
            cve=cve,
            cvss=cvss,
            description=desc,
            location=matched_at,
            data=_safe_data({"template_id": tid, "tags": info.get("tags"), "type": r.get("type")}),
            seen_at=r.get("timestamp"),
            flags=flags,
            provenance={"file": str(path), "format": "nuclei-jsonl", "template": tid},
        )


# ── Nmap XML (-oX) ─────────────────────────────────────────────────────────
_INSECURE_SERVICES = {
    21: ("ftp", "medium", "Cleartext FTP service exposed"),
    23: ("telnet", "high", "Cleartext Telnet administrative service exposed"),
    445: ("smb", "medium", "SMB file-sharing service exposed"),
    3389: ("rdp", "medium", "Remote Desktop (RDP) service exposed"),
    6379: ("redis", "high", "Redis in-memory datastore exposed on network"),
    9200: ("elasticsearch", "high", "Elasticsearch HTTP API exposed on network"),
    11211: ("memcached", "high", "Memcached service exposed on network"),
    27017: ("mongodb", "high", "MongoDB database exposed on network"),
}


def read_nmap_xml(path: Path) -> Iterator[Item]:
    tree = ET.parse(path)
    root = tree.getroot()
    prov = {"file": str(path), "format": "nmap-xml"}

    for host_el in root.findall("host"):
        status = host_el.find("status")
        if status is not None and status.get("state") == "down":
            continue
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        hn_el = host_el.find("hostnames/hostname")
        host = clean(
            (addr_el.get("addr") if addr_el is not None else "") or (hn_el.get("name") if hn_el is not None else ""),
            255,
        ) or None

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            port = _int(port_el.get("portid"))
            proto = clean(port_el.get("protocol") or "tcp", 16)
            svc_el = port_el.find("service")
            flags: list[str] = []
            svc_name = clean(svc_el.get("name") if svc_el is not None else "", 60)
            product = _text(svc_el.get("product") if svc_el is not None else "", flags, 80)
            version = _text(svc_el.get("version") if svc_el is not None else "", flags, 60)
            extrainfo = _text(svc_el.get("extrainfo") if svc_el is not None else "", flags, 200)
            label = " ".join(x for x in (product or svc_name, version) if x) or "unknown service"

            sev = "info"
            desc = extrainfo
            if port in _INSECURE_SERVICES:
                _, sev, note = _INSECURE_SERVICES[port]
                desc = f"{note}. {extrainfo}".strip()

            yield Item(
                kind="finding",
                title=f"Open {proto}/{port}: {label}",
                severity=sev,
                source="nmap.port_scan",
                host=host,
                port=port,
                description=desc,
                data=_safe_data({"service": svc_name, "product": product, "version": version, "protocol": proto}),
                flags=flags,
                provenance=prov,
            )

            for script_el in port_el.findall("script"):
                sflags: list[str] = []
                sid = clean(script_el.get("id"), 80)
                out = _text(script_el.get("output"), sflags, 500)
                if not out:
                    continue
                cve = _find_cve(sid, out)
                is_vuln = "vuln" in sid.lower() or "VULNERABLE" in out.upper() or cve is not None
                yield Item(
                    kind="finding",
                    title=f"NSE {sid} on {host}:{port}",
                    severity="high" if is_vuln else "info",
                    source=f"nmap.nse:{sid}",
                    host=host,
                    port=port,
                    cve=cve,
                    description=out,
                    data=_safe_data({"script_id": sid, "service": svc_name}),
                    flags=sflags,
                    provenance=prov,
                )


# ── Semgrep JSON (--json) ──────────────────────────────────────────────────
def read_semgrep_json(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    prov = {"file": str(path), "format": "semgrep-json"}
    for r in doc.get("results") or []:
        flags: list[str] = []
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        check_id = clean(r.get("check_id"), 120)
        msg = _text(extra.get("message") or check_id, flags, 500)
        file_path = clean(r.get("path"), 300)
        line = _int((r.get("start") or {}).get("line"))
        loc = f"{file_path}:{line}" if file_path and line else (file_path or None)
        sev_raw = meta.get("impact") or extra.get("severity")
        sev = norm_severity(sev_raw)
        cwe = meta.get("cwe")
        yield Item(
            kind="finding",
            title=f"{check_id}" + (f" ({file_path})" if file_path else ""),
            severity=sev,
            source="semgrep",
            cve=_find_cve(check_id, msg),
            description=msg,
            location=loc,
            data=_safe_data({"check_id": check_id, "cwe": cwe, "owasp": meta.get("owasp")}),
            flags=flags,
            provenance=prov,
        )


# ── Nessus (.nessus XML) ───────────────────────────────────────────────────
_NESSUS_SEV = {"4": "critical", "3": "high", "2": "medium", "1": "low", "0": "info"}


def read_nessus_xml(path: Path) -> Iterator[Item]:
    tree = ET.parse(path)
    root = tree.getroot()
    prov = {"file": str(path), "format": "nessus-xml"}

    for rh in root.findall(".//ReportHost"):
        host = clean(rh.get("name"), 255) or None
        for ri in rh.findall("ReportItem"):
            flags: list[str] = []
            sev = _NESSUS_SEV.get(str(ri.get("severity") or "0"), "info")
            port = _int(ri.get("port")) or None
            plugin_id = clean(ri.get("pluginID"), 30)
            plugin_name = _text(ri.get("pluginName"), flags, 200)
            synopsis = _text(ri.findtext("synopsis") or ri.findtext("description") or "", flags, 450)
            solution = _text(ri.findtext("solution") or "", flags, 200)
            plugin_out = _text(ri.findtext("plugin_output") or "", flags, 300)
            cve = clean(ri.findtext("cve") or "", 30).upper() or _find_cve(plugin_name, synopsis)
            cvss = _float(ri.findtext("cvss3_base_score") or ri.findtext("cvss_base_score"))
            desc = " ".join(x for x in (synopsis, f"Fix: {solution}" if solution else "") if x)
            yield Item(
                kind="finding",
                title=plugin_name or f"Nessus plugin {plugin_id}",
                severity=sev,
                source=f"nessus:{plugin_id}" if plugin_id else "nessus",
                host=host,
                port=port,
                cve=cve,
                cvss=cvss,
                description=desc,
                data=_safe_data({"plugin_id": plugin_id, "svc_name": ri.get("svc_name"), "output": plugin_out}),
                flags=flags,
                provenance=prov,
            )


# ── Snyk JSON (snyk test --json) ───────────────────────────────────────────
def read_snyk_json(path: Path) -> Iterator[Item]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    projects = doc if isinstance(doc, list) else [doc]
    for proj in projects:
        if not isinstance(proj, dict):
            continue
        pname = clean(proj.get("projectName") or proj.get("displayTargetFile"), 200) or None
        prov = {"file": str(path), "format": "snyk-json", "project": pname}
        for v in proj.get("vulnerabilities") or []:
            flags: list[str] = []
            sid = clean(v.get("id"), 60)
            pkg = clean(v.get("packageName") or v.get("name"), 80)
            ver = clean(v.get("version"), 60)
            title = _text(v.get("title") or sid, flags, 200)
            desc = _text(v.get("description") or "", flags, 450)
            cves = (v.get("identifiers") or {}).get("CVE") or []
            cve = (clean(cves[0], 30).upper() if isinstance(cves, list) and cves else None) or _find_cve(title, desc)
            cvss = _float(v.get("cvssScore"))
            fixed = v.get("fixedIn") or []
            fix_note = f" Fixed in: {', '.join(str(x) for x in fixed[:3])}." if fixed else ""
            yield Item(
                kind="finding",
                title=f"{title} in {pkg}@{ver}" if pkg else title,
                severity=norm_severity(v.get("severity")),
                source="snyk",
                host=pname,
                cve=cve,
                cvss=cvss,
                description=(desc + fix_note).strip(),
                location=f"{pname}:{pkg}@{ver}" if pname and pkg else pkg,
                data=_safe_data({"snyk_id": sid, "package": pkg, "version": ver, "fixed_in": fixed}),
                flags=flags,
                provenance=prov,
            )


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
    """Why a keyword-matched CVE probably does not apply. Empty list = no doubt."""
    doubts = []
    terms = {t for t in re.split(r"[\s/_()-]+", f"{product} {name}".lower()) if len(t) >= 4}
    text = cve_text.lower()
    defines = re.match(r"^\W*([\w.+-]+(?:\s+[\w.+-]+){0,3})\s+(?:is|are)\s+(?:a|an|the)\b", text)
    oracle = re.search(r"vulnerability in the (.+?) product of oracle", text)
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
    elif terms and any(re.search(rf"\b{re.escape(t)}\s+(?:container|image|docker image|plugin|module|"
                                 rf"extension|integration|add-?on)\b", text) for t in terms) and \
            not any(t in " ".join(text.split()[:3]) for t in terms):
        doubts.append("likely-mismatch")
    elif terms and not any(t in " ".join(text.split()[:20]) for t in terms):
        doubts.append("likely-mismatch")
    found = _VERSION.search(version or "")
    if found and _precise(found.group(0)):
        mine = _vtuple(found.group(0))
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
