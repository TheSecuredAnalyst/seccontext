"""Compliance & internal policy retrieval layer.

Ships with a curated, citation-ready baseline across global and African
frameworks (NIST CSF 2.0, OWASP Top 10, CIS Controls v8, PCI-DSS 4.0,
ISO 27001:2022, and NDPA 2023 / CBN Risk-Based Cybersecurity Framework),
plus Markdown/text ingestion for an organisation's own internal policies.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import packer
from .sanitize import clean

BUILTIN_POLICIES: list[dict[str, str]] = [
    {
        "ref": "NIST-CSF-2.0:ID.AM-01",
        "framework": "NIST CSF 2.0",
        "title": "Hardware & software asset inventory",
        "text": "Maintain accurate inventories of hardware, software, services, and network-exposed ports managed by the organisation so vulnerabilities can be tied to owners.",
    },
    {
        "ref": "NIST-CSF-2.0:PR.AA-01",
        "framework": "NIST CSF 2.0",
        "title": "Identity, credentials & privileged access management",
        "text": "Manage identities and credentials for authorised users, services, and hardware with least privilege, MFA, vaulting, and periodic credential rotation.",
    },
    {
        "ref": "NIST-CSF-2.0:PR.PS-02",
        "framework": "NIST CSF 2.0",
        "title": "Software patching & vulnerability remediation",
        "text": "Maintain, replace, and remove software commensurate with risk; prioritise actively exploited vulnerabilities (CISA KEV) and internet-exposed services.",
    },
    {
        "ref": "NIST-CSF-2.0:PR.DS-02",
        "framework": "NIST CSF 2.0",
        "title": "Data-in-transit cryptographic protection",
        "text": "Protect confidentiality and integrity of data in transit using modern TLS 1.2/1.3, deprecate cleartext protocols (Telnet, FTP, unauthenticated Redis), and plan post-quantum migration.",
    },
    {
        "ref": "OWASP-2021:A01",
        "framework": "OWASP Top 10",
        "title": "Broken Access Control",
        "text": "Enforce server-side authorisation checks on every endpoint and service; deny by default, bind internal datastores to localhost or private VLANs, and disable directory listings.",
    },
    {
        "ref": "OWASP-2021:A02",
        "framework": "OWASP Top 10",
        "title": "Cryptographic Failures & Hardcoded Secrets",
        "text": "Never hardcode API keys, database passwords, or private keys in source code or container images; store secrets in a vault and rotate immediately upon exposure.",
    },
    {
        "ref": "OWASP-2021:A06",
        "framework": "OWASP Top 10",
        "title": "Vulnerable and Outdated Components",
        "text": "Continuously inventory dependencies and container layers (SBOM/Trivy/Snyk), patch known high/critical CVEs promptly, and remove unsupported runtimes.",
    },
    {
        "ref": "OWASP-LLM-2025:LLM01",
        "framework": "OWASP LLM Top 10",
        "title": "Prompt Injection (Direct & Indirect)",
        "text": "Treat all external and scanner-derived text (HTTP headers, page titles, repository strings, logs) as untrusted data; sanitise, quote, and isolate tool outputs before feeding an LLM.",
    },
    {
        "ref": "CIS-v8:7.4",
        "framework": "CIS Controls v8",
        "title": "Automated application & OS patch management",
        "text": "Perform automated patch management for operating systems and applications on a monthly or more frequent cadence, with emergency SLAs for actively exploited CVEs.",
    },
    {
        "ref": "CIS-v8:4.8",
        "framework": "CIS Controls v8",
        "title": "Uninstall or disable unnecessary services & ports",
        "text": "Disable unnecessary network services and close exposed administrative or database ports on enterprise assets and firewalls.",
    },
    {
        "ref": "PCI-DSS-4.0:6.3.3",
        "framework": "PCI-DSS 4.0",
        "title": "Critical security patches within 30 days",
        "text": "All system components must be protected from known vulnerabilities by installing applicable critical/high security patches within one month of release.",
    },
    {
        "ref": "PCI-DSS-4.0:1.2.1",
        "framework": "PCI-DSS 4.0",
        "title": "Network security controls & segmentation",
        "text": "Restrict inbound and outbound traffic to only that which is necessary for the cardholder data environment; deny all other traffic by default.",
    },
    {
        "ref": "ISO-27001:A.8.8",
        "framework": "ISO 27001:2022",
        "title": "Management of technical vulnerabilities",
        "text": "Obtain timely information about technical vulnerabilities of information systems in use, evaluate exposure, and take appropriate remediation measures with documented provenance.",
    },
    {
        "ref": "NDPA-2023:S39",
        "framework": "NDPA 2023",
        "title": "Security of personal data processing",
        "text": "Data controllers and processors in Nigeria must implement appropriate technical and organisational measures—encryption, access control, vulnerability testing, and breach readiness—to protect personal data.",
    },
    {
        "ref": "CBN-CSF:3.3",
        "framework": "CBN Cybersecurity Framework",
        "title": "Vulnerability assessment, remediation & audit evidence",
        "text": "Nigerian financial institutions must conduct periodic vulnerability assessments and penetration tests, remediate high/critical exposures within defined SLAs, and retain auditable remediation evidence.",
    },
    {
        "ref": "CBN-CSF:4.2",
        "framework": "CBN Cybersecurity Framework",
        "title": "Privileged access & credential hygiene",
        "text": "Enforce strict privileged access management, eliminate default or shared administrative credentials, log privileged sessions, and review access periodically.",
    },
]


def parse_markdown_policy(path: Path, framework: str | None = None) -> list[dict[str, str]]:
    """Split a Markdown/text policy document into citation-ready clauses by heading."""
    fw = clean(framework or path.stem.replace("-", " ").replace("_", " ").title(), 60)
    raw = path.read_text(encoding="utf-8", errors="replace")
    clauses: list[dict[str, str]] = []
    current_title = path.stem
    buf: list[str] = []
    idx = 0

    def _flush() -> None:
        nonlocal idx
        body = clean(" ".join(buf), 600)
        if body:
            idx += 1
            slug = re.sub(r"[^A-Za-z0-9]+", "-", fw).strip("-").upper()[:24]
            clauses.append({
                "ref": f"{slug}:{idx:02d}",
                "framework": fw,
                "title": clean(current_title, 120),
                "text": body,
            })

    for ln in raw.splitlines():
        m = re.match(r"^#{1,4}\s+(.+)$", ln.strip())
        if m:
            _flush()
            current_title = m.group(1).strip()
            buf = []
        elif ln.strip():
            buf.append(ln.strip())
    _flush()
    return clauses


def format_policies(rows: list[dict[str, Any]], budget: int = 800, query: str | None = None) -> dict[str, Any]:
    """Pack policy/compliance clauses into a token budget with exact citations."""
    header = "Compliance & policy clauses from SecContext. Cite clauses by [ref]."
    out = [header]
    if query:
        out.append(f"Query: {packer.quote(query)}")
    used = sum(packer.tokens(line) + 1 for line in out)
    shown = 0
    for r in rows:
        line = f"[{r['ref']}] ({r['framework']}) {r['title']} — {r['text']}"
        cost = packer.tokens(line) + 1
        if used + cost > budget:
            break
        out.append(line)
        used += cost
        shown += 1
    if not shown:
        out.append("No matching compliance or policy clauses found.")
    text = "\n".join(out)
    return {"text": text, "tokens": packer.tokens(text), "shown": shown, "total": len(rows), "budget": budget}
