# SecContext 1.0

**Token-budgeted, prompt-injection-firewalled security context for AI assistants, MCP agents, and SOCs.**

Security scanners dump megabytes of noisy JSON/XML filled with attacker-controlled banners, duplicate findings, and theoretical CVEs. Feeding raw scan files to Claude, Cursor, or a local LLM wastes tokens, hides real attack paths, and exposes your AI agents to **indirect prompt injection**.

**SecContext** sits between your security stack and every AI assistant:

- **Universal Scanner Ingestion (Zero External Deps):** Auto-detects **Trivy JSON**, **Nuclei JSONL**, **Nmap XML**, **Semgrep JSON**, **Tenable Nessus `.nessus`**, **Snyk JSON**, **SARIF 2.1**, and **SecSuite** (files or directories).
- **Multi-Layer Prompt-Injection Firewall (`flag` | `redact` | `quarantine`):** Detects invisible Unicode Tag (`U+E0000–E007F`) and BiDi smuggling *before* control stripping, Base64-encoded instructions, MCP/shell tool hijacks, role spoofing, and Markdown/webhook data exfiltration — redacting or quarantining hostile payloads before any LLM sees them.
- **CISA KEV + EPSS Prioritisation & Doubtful-CVE Filtering:** Lifts actively exploited vulnerabilities to the top of the token budget while flagging keyword-mismatched or already-patched CVEs so false positives never crowd out real risk.
- **Standalone Attack-Path Correlation:** Correlates exposed datastores, CISA KEVs, leaked secrets + vulns, hot hosts, and hostile AI-targeted banners out of the box (plus optional SecSuite community rules).
- **Compliance & Policy Retrieval:** Built-in citation-ready clauses for **NIST CSF 2.0**, **OWASP Top 10 & LLM Top 10**, **CIS v8**, **PCI-DSS 4.0**, **ISO 27001**, **NDPA 2023**, and **CBN Cybersecurity Framework**, plus Markdown ingestion for your internal policies.
- **Multi-Workspace Isolation + Audit Trail + Web Command Center:** Isolate MSSP client tenants (`-w client-name`), audit every AI query, serve a read-only **MCP server**, or launch the interactive dark-mode HTTP API & dashboard (`seccontext serve`).

Defensive by design: SecContext never runs scans, never touches targets, and all 9 MCP tools are strictly read-only.

## Quick Start (60-Second Interactive Demo)

```bash
pip install -e ".[mcp]"
seccontext demo                                     # seeds realistic Trivy/Nmap/Nuclei/Semgrep scans + 3 prompt injections
seccontext -w acme-fintech --firewall redact overview
seccontext -w acme-fintech firewall
seccontext -w acme-fintech savings
seccontext -w acme-fintech serve --port 8787        # interactive Web Command Center + REST API
```

## Real-World Usage

```bash
seccontext -w prod ingest ./scans/                  # auto-reads Trivy, Nuclei, Nmap, Nessus, Semgrep, Snyk, SARIF
seccontext -w prod enrich --online                  # sync CISA KEV + FIRST.org EPSS
seccontext -w prod overview -b 1500                 # worst first, never over budget
seccontext -w prod policy "prompt injection"        # cite OWASP / NIST / PCI / CBN / NDPA clauses
seccontext -w prod policy --ingest corp-policy.md   # add your own internal security policies
seccontext -w prod ask "What should I fix first?" -m llama3.1
```

### MCP Server (Claude Desktop, Cursor, Windsurf, Local Agents)

```json
{
  "mcpServers": {
    "seccontext": {
      "command": "seccontext",
      "args": ["-w", "prod", "--firewall", "redact", "mcp"]
    }
  }
}
```

**9 Read-Only MCP Tools:** `security_overview`, `search_findings`, `host_findings`, `list_correlations`, `get_finding`, `firewall_status`, `inspect_quarantined`, `lookup_policy`, `token_savings`.

## Licence & Commercial Licensing

Open core under **AGPL-3.0-or-later**. Commercial licences (for AGPL-averse enterprises, MSSP multi-tenant deployments, SSO/RBAC, and managed advisory feeds) are available through **ARX AMANI Technologies** / [TheSecuredAnalyst](https://github.com/TheSecuredAnalyst).
