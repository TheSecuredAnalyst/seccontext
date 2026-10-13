"""Run SecSuite's correlation engine over everything in the store.

SecSuite is optional. Without it, ingest/search/packing all work and this step
reports that correlation is unavailable.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from .models import Item
from .sanitize import clean
from .store import Store


def available() -> bool:
    try:
        import modules.correlation  # noqa: F401  (SecSuite)
        return True
    except ImportError:
        return False


def run(store: Store, extra_rule_dirs: list[Path] | None = None) -> int:
    """Recompute correlations from the current findings. Returns how many fired."""
    from core.models import ScanResult, Severity, Target
    from modules.correlation import CorrelationEngine, build_graph, load_rules

    engine = CorrelationEngine(load_rules(*(extra_rule_dirs or [])))
    # Doubtful CVE matches (wrong product / older versions) must not become the
    # evidence for a "critical path" — that would turn a false match into a headline.
    findings = [f for f in store.query(kind="finding", limit=100_000)
                if not any(fl.startswith("likely-") for fl in f["flags"])]

    by_host: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_host[f["host"] or "(no host)"].append(f)

    store.clear_kind("correlation")
    fired: list[Item] = []
    for host, rows in by_host.items():
        target = Target.from_string(host if host != "(no host)" else "unknown")
        results: dict[str, ScanResult] = {}
        origin: dict[int, str] = {}  # id(Finding) -> item key, to point evidence back

        # Services first, so the graph has host -> port -> service to anchor CVEs on.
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
            ))

    store.add_many(fired)
    return len(fired)
