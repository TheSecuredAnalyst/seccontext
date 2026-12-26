"""Threat-intelligence enrichment: CISA KEV + EPSS prioritization.

Works offline out-of-the-box using a curated high-impact KEV seed + optional
local cache (~/.seccontext/kev_cache.json), and can sync live feeds from
CISA KEV and FIRST.org EPSS when network access is explicitly enabled.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any

from .store import DEFAULT_DB, Store

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve="
DEFAULT_CACHE = DEFAULT_DB.parent / "kev_cache.json"

# Built-in offline high-impact KEV seed so air-gapped & instant demos always
# surface actively exploited CVEs ahead of theoretical CVSS noise.
BUILTIN_KEV: dict[str, dict[str, str]] = {
    "CVE-2021-44228": {"vendor": "Apache", "product": "Log4j2", "name": "Log4Shell RCE", "ransomware": "Known"},
    "CVE-2021-26855": {"vendor": "Microsoft", "product": "Exchange", "name": "ProxyLogon SSRF", "ransomware": "Known"},
    "CVE-2021-34473": {"vendor": "Microsoft", "product": "Exchange", "name": "ProxyShell RCE", "ransomware": "Known"},
    "CVE-2022-22965": {"vendor": "VMware", "product": "Spring Framework", "name": "Spring4Shell RCE", "ransomware": "Unknown"},
    "CVE-2023-22515": {"vendor": "Atlassian", "product": "Confluence", "name": "Broken Access Control", "ransomware": "Known"},
    "CVE-2023-23397": {"vendor": "Microsoft", "product": "Outlook", "name": "NTLM Credential Leak", "ransomware": "Unknown"},
    "CVE-2023-34362": {"vendor": "Progress", "product": "MOVEit Transfer", "name": "SQL Injection RCE", "ransomware": "Known"},
    "CVE-2023-38545": {"vendor": "curl", "product": "libcurl", "name": "SOCKS5 Heap Buffer Overflow", "ransomware": "Unknown"},
    "CVE-2023-4966": {"vendor": "Citrix", "product": "NetScaler ADC", "name": "CitrixBleed Session Hijack", "ransomware": "Known"},
    "CVE-2024-21762": {"vendor": "Fortinet", "product": "FortiOS", "name": "Out-of-Bounds Write RCE", "ransomware": "Known"},
    "CVE-2024-21887": {"vendor": "Ivanti", "product": "Connect Secure", "name": "Command Injection", "ransomware": "Known"},
    "CVE-2024-23897": {"vendor": "Jenkins", "product": "Jenkins", "name": "Arbitrary File Read", "ransomware": "Unknown"},
    "CVE-2024-27198": {"vendor": "JetBrains", "product": "TeamCity", "name": "Authentication Bypass", "ransomware": "Known"},
    "CVE-2024-3094": {"vendor": "Tukaani", "product": "XZ Utils", "name": "Supply Chain Backdoor", "ransomware": "Unknown"},
    "CVE-2024-32002": {"vendor": "Git", "product": "Git", "name": "Submodule RCE", "ransomware": "Unknown"},
    "CVE-2024-3400": {"vendor": "Palo Alto", "product": "PAN-OS", "name": "GlobalProtect Command Injection", "ransomware": "Known"},
    "CVE-2024-38077": {"vendor": "Microsoft", "product": "Windows RDL", "name": "MadLicense RCE", "ransomware": "Unknown"},
    "CVE-2024-4577": {"vendor": "PHP", "product": "PHP CGI", "name": "Argument Injection RCE", "ransomware": "Known"},
    "CVE-2024-6387": {"vendor": "OpenBSD", "product": "OpenSSH", "name": "regreSSHion Signal Handler RCE", "ransomware": "Unknown"},
    "CVE-2025-0282": {"vendor": "Ivanti", "product": "Connect Secure", "name": "Stack Buffer Overflow RCE", "ransomware": "Known"},
    "CVE-2025-24813": {"vendor": "Apache", "product": "Tomcat", "name": "Partial PUT RCE", "ransomware": "Unknown"},
    "CVE-2025-31324": {"vendor": "SAP", "product": "NetWeaver", "name": "Unrestricted File Upload RCE", "ransomware": "Known"},
}

BUILTIN_EPSS: dict[str, float] = {
    "CVE-2021-44228": 0.975,
    "CVE-2023-34362": 0.972,
    "CVE-2023-4966": 0.968,
    "CVE-2024-21762": 0.964,
    "CVE-2024-21887": 0.969,
    "CVE-2024-3400": 0.971,
    "CVE-2024-4577": 0.958,
    "CVE-2024-27198": 0.942,
    "CVE-2024-32002": 0.410,
    "CVE-2024-6387": 0.620,
    "CVE-2025-0282": 0.945,
    "CVE-2025-24813": 0.890,
}


def load_kev(cache_path: Path = DEFAULT_CACHE) -> dict[str, dict[str, str]]:
    """Return merged built-in + locally cached CISA KEV catalog."""
    catalog = dict(BUILTIN_KEV)
    if cache_path.is_file():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(cached, dict):
                catalog.update(cached)
        except (OSError, json.JSONDecodeError):
            pass
    return catalog


def sync_kev(cache_path: Path = DEFAULT_CACHE, timeout: int = 12) -> int:
    """Download the latest CISA KEV catalog into the local cache."""
    req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "SecContext/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    catalog: dict[str, dict[str, str]] = {}
    for v in raw.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").upper()
        if cid:
            catalog[cid] = {
                "vendor": str(v.get("vendorProject") or ""),
                "product": str(v.get("product") or ""),
                "name": str(v.get("vulnerabilityName") or ""),
                "due_date": str(v.get("dueDate") or ""),
                "ransomware": str(v.get("knownRansomwareCampaignUse") or "Unknown"),
            }
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(catalog), encoding="utf-8")
    return len(catalog)


def fetch_epss(cves: list[str], timeout: int = 10) -> dict[str, float]:
    """Fetch EPSS scores from FIRST.org for up to 100 CVEs; falls back cleanly offline."""
    scores = {c: BUILTIN_EPSS[c] for c in cves if c in BUILTIN_EPSS}
    unique = sorted({c.upper() for c in cves if c})[:100]
    if not unique:
        return scores
    try:
        url = EPSS_API_URL + ",".join(unique)
        req = urllib.request.Request(url, headers={"User-Agent": "SecContext/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        for row in payload.get("data") or []:
            cid = str(row.get("cve") or "").upper()
            try:
                scores[cid] = round(float(row["epss"]), 4)
            except (KeyError, TypeError, ValueError):
                pass
    except OSError:
        pass
    return scores


def enrich_store(
    store: Store,
    *,
    workspace: str | None = None,
    allow_network: bool = False,
    cache_path: Path = DEFAULT_CACHE,
) -> dict[str, Any]:
    """Annotate findings with CISA KEV flags and EPSS exploitation probabilities."""
    if allow_network:
        try:
            sync_kev(cache_path)
        except OSError:
            pass

    kev = load_kev(cache_path)
    rows = store.query(kind="finding", workspace=workspace, limit=50_000)
    cves = sorted({r["cve"] for r in rows if r["cve"]})
    epss = fetch_epss(cves) if allow_network else {c: BUILTIN_EPSS[c] for c in cves if c in BUILTIN_EPSS}

    kev_hits = 0
    epss_hits = 0
    for r in rows:
        cve = r["cve"]
        if not cve:
            continue
        # Never promote doubtful CVE mismatches to KEV!
        if any(f.startswith("likely-") for f in r["flags"]):
            continue
        flags = list(r["flags"])
        data = dict(r["data"])
        changed = False

        if cve in kev:
            if "cisa-kev" not in flags:
                flags.append("cisa-kev")
                changed = True
            if data.get("kev") != kev[cve]:
                data["kev"] = kev[cve]
                changed = True
            kev_hits += 1

        if cve in epss:
            if data.get("epss") != epss[cve]:
                data["epss"] = epss[cve]
                changed = True
            if epss[cve] >= 0.5 and "high-epss" not in flags:
                flags.append("high-epss")
                changed = True
            epss_hits += 1

        if changed:
            store.update_enrichment(r["key"], flags, data)

    store.db.commit()
    return {"checked": len(cves), "kev_hits": kev_hits, "epss_hits": epss_hits}
