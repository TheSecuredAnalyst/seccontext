# SecContext 2.0

**Token-budgeted AI Security Context, Self-Evolving Prompt-Injection Firewall & Universal Inline MCP Proxy.**

Security scanners and third-party MCP servers dump megabytes of noisy JSON/XML filled with attacker-controlled banners, invisible Unicode smuggling, duplicate findings, and mutating tool schemas. **SecContext** sits between your security stack, your MCP tools, and every AI agent:

- **Universal Scanner Ingestion (Zero External Deps):** Auto-detects **Trivy JSON**, **Nuclei JSONL**, **Nmap XML**, **Semgrep JSON**, **Tenable Nessus `.nessus`**, **Snyk JSON**, **SARIF 2.1**, and **SecSuite** (files or directories).
- **6-Layer Prompt-Injection Firewall (`flag` | `redact` | `quarantine`):** Defends against invisible Unicode Tags (`U+E0000–E007F`) & zero-width interleaving, Cyrillic/Greek/Math homoglyph spoofing, Base64/Hex/URL/ROT13 encodings, cross-field split payloads, MCP tool hijacks, and Markdown/webhook data exfiltration.
- **Self-Checking & Self-Evolving Adversarial Immune Engine:** `seccontext self-check` continuously attacks the live firewall across 15 evasion families while gating on `0%` false positives against real CVE/banner data. `seccontext evolve` synthesizes and seals SHA-256-verified declarative Immune Rule Packs (no unsafe `eval()`).
- **Universal Inline MCP Firewall Proxy + ABOM Rug-Pull Blocker:** `seccontext proxy -- <upstream_mcp>` pins SHA-256 digests of every upstream MCP tool (`abom_tools`), blocks **Tool Poisoning** on `tools/list`, kills **Mid-Session Rug Pulls** the millisecond a tool mutates, and redacts hostile `tools/call` outputs in real time.
- **Tamper-Evident SHA-256 AI Flight Recorder:** Every AI query, MCP block, and firewall evolution is hash-chained (`seccontext verify-ledger`) for ISO 42001, EU AI Act, SOC 2, and CBN CSF audits.
- **CISA KEV + EPSS Prioritisation, Standalone Correlator & Compliance Clauses:** Built-in attack-path correlation and citation-ready clauses for **NIST CSF 2.0**, **OWASP Top 10 & LLM Top 10**, **CIS v8**, **PCI-DSS 4.0**, **ISO 27001**, **NDPA 2023**, and **CBN CSF**.

## Quick Start (60-Second Interactive Demo)

```bash
pip install "seccontext[mcp]"
seccontext demo                                     # realistic Trivy/Nmap/Nuclei/Semgrep + 3 prompt injections + ABOM rug pull
seccontext self-check                               # 100% immunity across 15 evasion families, 0% false positives
seccontext -w acme-fintech serve --port 8787        # interactive Web Command Center + REST API
```

## Inline MCP Firewall Proxy (Stop Tool Poisoning & Rug Pulls)

Wrap *any* third-party MCP server in Claude Desktop, Cursor, or Windsurf:

```json
{
  "mcpServers": {
    "github-protected": {
      "command": "seccontext",
      "args": ["-w", "prod", "--firewall", "redact", "proxy", "--server-id", "github-mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

## GitHub Action (PR Security Gate + AI Reviewer Protection)

```yaml
- name: SecContext AI Security Gate
  uses: TheSecuredAnalyst/seccontext@v2
  with:
    scan-paths: "trivy.json semgrep.sarif"
    firewall-mode: redact
    fail-on-kev: "true"
    fail-on-injection: "true"
```

## Docker (Hardened Non-Root Container)

```bash
docker compose up -d
# Dashboard: http://127.0.0.1:8787   Health: http://127.0.0.1:8787/api/health
```

## Commercial Licensing & Pricing

Open core under **AGPL-3.0-or-later**. Commercial licenses for AGPL-averse enterprises, Team Pro (**$199/mo**), and Multi-Tenant Enterprise / MSSP deployments (**$1,500/mo** with ArxVault Zero-Standing-Secret JIT Agent Vault integration) are available at [seccontext.arxamani.com](https://seccontext.arxamani.com) / [ARX AMANI Technologies](https://arxamani.com).
