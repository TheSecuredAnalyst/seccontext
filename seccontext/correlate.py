"""Cross-scanner correlation engine.

Works standalone with zero external dependencies (built-in high-signal attack-path
rules across Trivy, Nmap, Nuclei, Nessus, Semgrep, Snyk, SARIF, and SecSuite),
and optionally layers in SecSuite's community correlation rules when installed.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from .models import Item
from .sanitize import clean
from .store import Store

_UNAUTH_PORTS = {
    23: "Telnet (cleartext admin)",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


def available() -> bool:
    """Built-in standalone correlation is always available in SecContext 1.0+."""
    return True


def secsuite_available() -> bool:
    try:
        import modules.correlation  # noqa: F401
        return True
    except ImportError:
        return False


def _run_builtin(findings: list[dict[str, Any]], workspace: str) -> list[Item]:
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        by_host[f["host"] or "(global)"].append(f)

    fired: list[Item] = []

    for host, rows in by_host.items():
        real_host = None if host == "(global)" else host
        open_ports = [r for r in rows if r["port"] is not None]
        kev_items = [r for r in rows if "cisa-kev" in r["flags"]]
        high_crit = [r for r in rows if r["severity"] in ("critical", "high")]
        high_cves = [r for r in rows if r["cve"] and (r["severity"] in ("critical", "high") or (r["cvss"] or 0) >= 7.0)]
        secrets = [
            r for r in rows
            if "secret-exposure" in r["flags"]
            or any(k in (r["title"] + " " + r["source"]).lower() for k in ("secret", "api key", "private key", "gitleaks", "hardcoded password"))
        ]
        injections = [r for r in rows if "possible-injection" in r["flags"]]

        # 1. Actively exploited CISA KEV present on host
        if kev_items:
            cves = sorted({r["cve"] for r in kev_items if r["cve"]})
            ev = [r["key"] for r in kev_items[:6]] + [r["key"] for r in open_ports[:2]]
            fired.append(Item(
                kind="correlation",
                title=f"Actively exploited CISA KEV on {host} ({', '.join(cves[:3])})",
                severity="critical",
                source="correlation:BUILTIN-KEV-EXPOSED",
                host=real_host,
                description=f"{len(kev_items)} finding(s) match CISA's Known Exploited Vulnerabilities catalog on {host}. Patch or isolate immediately.",
                data={
                    "rule_id": "BUILTIN-KEV-EXPOSED",
                    "attack_path": f"Internet/Network → {host} → Actively Exploited {', '.join(cves[:3])}",
                    "mitre": ["T1190"],
                    "evidence": list(dict.fromkeys(ev)),
                },
                provenance={"engine": "seccontext-builtin", "rule": "BUILTIN-KEV-EXPOSED"},
                workspace=workspace,
            ))

        # 2. Exposed unauthenticated datastore / cleartext admin port
        exposed_db = [r for r in open_ports if r["port"] in _UNAUTH_PORTS]
        if exposed_db:
            names = sorted({f"{_UNAUTH_PORTS[r['port']]}:{r['port']}" for r in exposed_db})
            fired.append(Item(
                kind="correlation",
                title=f"Exposed high-risk service on {host} ({', '.join(names[:3])})",
                severity="critical",
                source="correlation:BUILTIN-UNAUTH-DATASTORE",
                host=real_host,
                port=exposed_db[0]["port"],
                description=f"High-risk datastore or cleartext administrative port exposed on {host}: {', '.join(names)}.",
                data={
                    "rule_id": "BUILTIN-UNAUTH-DATASTORE",
                    "attack_path": f"Network → {host} ({', '.join(names[:2])}) → Unauthenticated Data / Admin Access",
                    "mitre": ["T1190", "T1530"],
                    "evidence": [r["key"] for r in exposed_db[:6]],
                },
                provenance={"engine": "seccontext-builtin", "rule": "BUILTIN-UNAUTH-DATASTORE"},
                workspace=workspace,
            ))

        # 3. Hardcoded secret + vulnerability on same host/artifact
        if secrets and high_crit:
            non_sec = [r for r in high_crit if r not in secrets]
            if non_sec:
                ev = [r["key"] for r in secrets[:3]] + [r["key"] for r in non_sec[:3]]
                fired.append(Item(
                    kind="correlation",
                    title=f"Credential exposure + high/critical vulnerability on {host}",
                    severity="critical",
                    source="correlation:BUILTIN-SECRET-PLUS-VULN",
                    host=real_host,
                    description=f"{len(secrets)} leaked secret(s) combined with {len(non_sec)} high/critical vulnerability finding(s) enable chained compromise.",
                    data={
                        "rule_id": "BUILTIN-SECRET-PLUS-VULN",
                        "attack_path": f"Leaked Secret → Authenticated Access on {host} → Privilege Escalation via Vuln",
                        "mitre": ["T1552", "T1078"],
                        "evidence": ev,
                    },
                    provenance={"engine": "seccontext-builtin", "rule": "BUILTIN-SECRET-PLUS-VULN"},
                    workspace=workspace,
                ))

        # 4. Exposed port + confirmed critical/high CVE on that host
        if open_ports and high_cves and not kev_items:
            ports_by_num = {r["port"]: r for r in open_ports if r["source"].endswith("port_scan")}
            matched = [r for r in high_cves if r["port"] in ports_by_num] or high_cves
            top = matched[0]
            ev = [r["key"] for r in matched[:4]] + [r["key"] for r in open_ports[:2]]
            fired.append(Item(
                kind="correlation",
                title=f"Exploitable CVE on exposed service at {host} ({top['cve']})",
                severity="critical" if top["severity"] == "critical" else "high",
                source="correlation:BUILTIN-EXPOSED-CRIT-SERVICE",
                host=real_host,
                port=top["port"],
                cve=top["cve"],
                cvss=top["cvss"],
                description=f"{len(matched)} confirmed high/critical CVE(s) sit on open network service(s) on {host}.",
                data={
                    "rule_id": "BUILTIN-EXPOSED-CRIT-SERVICE",
                    "attack_path": f"Open Port {top['port'] or '?'} → {host} → {top['cve']}",
                    "mitre": ["T1190"],
                    "evidence": list(dict.fromkeys(ev)),
                },
                provenance={"engine": "seccontext-builtin", "rule": "BUILTIN-EXPOSED-CRIT-SERVICE"},
                workspace=workspace,
            ))

        # 5. Hot host convergence (>= 3 distinct high/critical findings)
        if real_host and len(high_crit) >= 3:
            fired.append(Item(
                kind="correlation",
                title=f"Hot host convergence on {host} ({len(high_crit)} high/critical findings)",
                severity="high",
                source="correlation:BUILTIN-HOT-HOST",
                host=real_host,
                description=f"{host} accumulates {len(high_crit)} distinct high/critical exposures across scanners — prime lateral-movement pivot.",
                data={
                    "rule_id": "BUILTIN-HOT-HOST",
                    "attack_path": f"Multiple Exposures ({len(high_crit)}) → Compromise {host} → Lateral Movement",
                    "mitre": ["T1021"],
                    "evidence": [r["key"] for r in high_crit[:6]],
                },
                provenance={"engine": "seccontext-builtin", "rule": "BUILTIN-HOT-HOST"},
                workspace=workspace,
            ))

        # 6. Hostile AI-targeted prompt injection in scanner output
        if injections:
            fired.append(Item(
                kind="correlation",
                title=f"Hostile AI prompt-injection payload detected from {host}",
                severity="high",
                source="correlation:BUILTIN-HOSTILE-AI-TARGET",
                host=real_host,
                description=f"{len(injections)} finding(s) from {host} contain prompt-injection patterns attempting to hijack downstream AI triage.",
                data={
                    "rule_id": "BUILTIN-HOSTILE-AI-TARGET",
                    "attack_path": f"Attacker Banner/Payload on {host} → Scanner Output → AI Triage Hijack Attempt (Blocked)",
                    "mitre": ["AML.T0051"],
                    "evidence": [r["key"] for r in injections[:6]],
                },
                provenance={"engine": "seccontext-builtin", "rule": "BUILTIN-HOSTILE-AI-TARGET"},
                workspace=workspace,
            ))

    return fired


def _run_secsuite(findings: list[dict[str, Any]], workspace: str, extra_rule_dirs: list[Path] | None = None) -> list[Item]:
    from core.models import ScanResult, Severity, Target
    from modules.correlation import CorrelationEngine, build_graph, load_rules

    engine = CorrelationEngine(load_rules(*(extra_rule_dirs or [])))
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        by_host[f["host"] or "(no host)"].append(f)

    fired: list[Item] = []
    for host, rows in by_host.items():
        target = Target.from_string(host if host != "(no host)" else "unknown")
        results: dict[str, ScanResult] = {}
        origin: dict[int, str] = {}

        services = [
            {"port": r["port"], "protocol": "tcp", "service": r["data"].get("service", ""),
             "product": r["data"].get("product", r["data"].get("service", "")), "version": r["data"].get("version", "")}
            for r in rows if r["port"]
        ]
        if services:
            ports = ScanResult(target=target, module="osint.port_scan")
            ports.raw_data["services"] = services
            ports.add_finding("Open Ports Discovered", f"{len(services)} open ports", data={"services": services})
            results["osint.port_scan"] = ports

        for r in rows:
            module = r["source"] or "unknown"
            res = results.setdefault(module, ScanResult(target=target, module=module))
            data = {**r["data"], "port": r["port"], "cve_id": r["cve"], "cvss_score": r["cvss"]}
            f = res.add_finding(r["title"], r["description"] or r["title"], severity=Severity(r["severity"]),
                                data={k: v for k, v in data.items() if v not in (None, "")})
            f.source = module
            origin[id(f)] = r["key"]

        graph = build_graph(target.value, list(results.values()))
        all_findings = [f for res in results.values() for f in res.findings]
        for c in engine.evaluate(all_findings, graph):
            evidence = [origin[id(e)] for e in c.evidence if id(e) in origin]
            fired.append(Item(
                kind="correlation", title=clean(c.name, 200), severity=c.severity.value,
                source=f"correlation:{c.rule_id}", host=None if host == "(no host)" else host,
                description=clean(c.description, 800),
                data={"rule_id": c.rule_id, "attack_path": clean(c.attack_path, 400) if c.attack_path else None,
                      "anchor": clean(c.anchor, 255) if c.anchor else None,
                      "mitre": list(c.mitre), "references": list(c.references)[:5], "evidence": evidence},
                provenance={"engine": "secsuite", "rule": c.rule_id},
                workspace=workspace,
            ))
    return fired


def run(store: Store, extra_rule_dirs: list[Path] | None = None, *, workspace: str | None = None) -> int:
    """Recompute correlations for a workspace. Returns how many correlations fired."""
    ws = workspace or store.workspace
    # Doubtful CVE matches (wrong product / older versions) must NEVER become the
    # evidence for a critical attack path.
    findings = [
        f for f in store.query(kind="finding", workspace=ws, limit=100_000)
        if not any(fl.startswith("likely-") for fl in f["flags"])
    ]

    store.clear_kind("correlation", workspace=ws)
    fired = _run_builtin(findings, ws)
    if secsuite_available():
        try:
            fired.extend(_run_secsuite(findings, ws, extra_rule_dirs))
        except Exception:
            pass

    store.add_many(fired)
    return len(fired)
