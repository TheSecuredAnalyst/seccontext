"""CI/CD Security Gate & GitHub Pull Request Markdown reporter (`seccontext ci-report`).

Designed for GitHub Actions, GitLab CI, and local pre-merge checks:
- Ingests any supported scan files or directories (Trivy, Semgrep, SARIF, Nuclei, Nmap, Snyk, Nessus)
- Runs offline CISA KEV/EPSS enrichment + standalone attack-path correlation
- Enforces Prompt-Injection Firewall (`redact` by default) so hostile repo/scan strings never poison AI reviewers
- Outputs a compact Markdown PR summary (under token budget) and returns non-zero exit codes on configured gates
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import correlate, enrich, ingest
from .models import SEVERITY_RANK
from .service import Context
from .store import Store


def build_ci_report(
    store: Store,
    paths: list[str | Path],
    *,
    workspace: str = "ci",
    firewall_mode: str = "redact",
    budget: int = 800,
    fail_on_kev: bool = True,
    fail_on_injection: bool = True,
    fail_on_severity: str | None = None,
) -> dict[str, Any]:
    """Ingest scan artifacts, correlate, enrich, and generate a Markdown PR report + exit code."""
    files = ingest.iter_files([Path(p) for p in paths])
    ingested_files: list[str] = []
    skipped_files: list[str] = []

    for fp in files:
        try:
            fmt, items = ingest.read(fp)
        except (ValueError, OSError):
            skipped_files.append(str(fp))
            continue
        for it in items:
            it.workspace = workspace
        store.add_many(items)
        raw = fp.stat().st_size if fmt != "secsuite-db" else len(ingest.raw_records_json(fp))
        store.record_source(fp.name, fmt, raw, (raw + 3) // 4, len(items), workspace=workspace)
        ingested_files.append(f"{fp.name} ({fmt})")

    enr = enrich.enrich_store(store, workspace=workspace, allow_network=False)
    corrs = correlate.run(store, workspace=workspace)

    ctx = Context(store, workspace=workspace, firewall_mode=firewall_mode, actor="ci")
    stats = store.stats(workspace=workspace)
    sav = ctx.savings()
    ov = ctx.overview(budget)

    # Evaluate CI gate rules
    gate_failures: list[str] = []
    if fail_on_kev and stats["kev"] > 0:
        gate_failures.append(f"{stats['kev']} actively exploited CISA KEV finding(s) detected")
    if fail_on_injection and stats["flagged"] > 0:
        gate_failures.append(f"{stats['flagged']} indirect prompt-injection payload(s) detected in scan output")
    if fail_on_severity and fail_on_severity in SEVERITY_RANK:
        threshold = SEVERITY_RANK[fail_on_severity]
        severe = [
            r for r in store.query(kind="finding", workspace=workspace, limit=5000)
            if r["sev_rank"] <= threshold and not any(fl.startswith("likely-") for fl in r["flags"])
        ]
        if severe:
            gate_failures.append(f"{len(severe)} confirmed finding(s) at or above `{fail_on_severity}` severity")

    status_badge = "FAIL" if gate_failures else "PASS"
    icon = "🔴" if gate_failures else "🟢"
    ratio_str = f"{sav['ratio']}×" if sav.get("ratio") else "—"

    lines = [
        f"## {icon} SecContext Security Gate — **{status_badge}**",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| **Findings** | `{stats['findings']}` across `{stats['hosts']}` host(s)/artifact(s) |",
        f"| **CISA KEV Urgent** | `{stats['kev']}` |",
        f"| **Correlated Attack Paths** | `{corrs}` |",
        f"| **Prompt Injections Caught** | `{stats['flagged']}` (firewall: `{firewall_mode.upper()}`) |",
        f"| **AI Token Compression** | `{ratio_str}` (`{sav['raw_tokens']:,}` raw → `{ov['tokens']:,}` budgeted) |",
        "",
    ]

    if gate_failures:
        lines.append("### Gate Failures")
        for reason in gate_failures:
            lines.append(f"- ❌ {reason}")
        lines.append("")

    lines.append("### AI-Ready Budgeted Context (Safe for Automated PR Reviewers)")
    lines.append("```text")
    lines.append(ov["text"])
    lines.append("```")
    if ingested_files:
        lines.append(f"\n*Scanned: {', '.join(ingested_files[:10])}*")

    markdown = "\n".join(lines) + "\n"

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(markdown + "\n")
        except OSError:
            pass

    return {
        "passed": not gate_failures,
        "exit_code": 1 if gate_failures else 0,
        "gate_failures": gate_failures,
        "markdown": markdown,
        "stats": stats,
        "enrichment": enr,
        "correlations": corrs,
        "ingested_files": ingested_files,
        "skipped_files": skipped_files,
    }
