# SecContext 2.0 × ArxVault — Architecture & Zero-Standing-Secret JIT Broker Specification

**Version:** 2.0.0  
**Author:** Oluwagbenga Samuel Ogungbemi (ARX AMANI Technologies Limited)  
**Repositories:** `seccontext` (Python, AGPL-3.0 + Commercial) · `security_vault` / ArxVault (Laravel 12 PAM)

---

## 1. Three-Layer Security Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  AI Agent / IDE / Autonomous SOC (Claude, Cursor, Codex, Local Ollama)     │
│  • Holds ZERO static API keys, DB passwords, or .env credentials           │
└───────────────────────────────┬────────────────────────────────────────────┘
                                │ JSON-RPC 2.0 (MCP stdio) / REST API
┌───────────────────────────────▼────────────────────────────────────────────┐
│  SecContext 2.0 Inline Firewall Proxy & Context Control Plane              │
│                                                                            │
│  [Layer 1] Self-Evolving 6-Layer Prompt-Injection Firewall                 │
│     • Invisible Unicode Tags (U+E0000-E007F) & zero-width interleaving     │
│     • NFKC + Cyrillic/Greek/Math homoglyph confusable folding              │
│     • Base64 / Hex / URL / ROT13 multi-encoding peelers                    │
│     • Cross-field split-payload window detection                           │
│     • `seccontext self-check` + `seccontext evolve` (SHA-256 signed packs) │
│                                                                            │
│  [Layer 2] ABOM Schema Pinning + Rug-Pull Blocker + AI Flight Recorder     │
│     • Canonical SHA-256 digest of every MCP tool `{name,desc,inputSchema}` │
│     • Blocks Tool Poisoning on `tools/list` and kills Mid-Session Rug Pull │
│     • Tamper-evident SHA-256 hash-chained `audit_log` (`verify-ledger`)    │
│                                                                            │
│  [Layer 3] Zero-Standing-Secret JIT Agent Credential Broker                │
│     • Pre-flight gates: ABOM pinned + Firewall clean + Ledger untampered   │
│     • Mints 5–60s ephemeral lease from ArxVault server-side ONLY           │
│     • Scrubs any credential echo (`[REDACTED:EPHEMERAL_CREDENTIAL]`)       │
│     • Guaranteed `POST /api/v1/agent-broker/revoke` on call exit           │
└──────────────┬───────────────────────────────────────────┬─────────────────┘
               │ Sanitized MCP call + server-side token    │ HTTPS + Sanctum
┌──────────────▼───────────────────────┐   ┌───────────────▼─────────────────┐
│  Any Upstream MCP Server / Scanners  │   │  ArxVault (`security_vault`)    │
│  Trivy · Nuclei · Nmap · Semgrep     │   │  • AES-256-GCM Envelope Crypto  │
│  Nessus · Snyk · SARIF · GitHub MCP  │   │  • Tier-0 Crown Jewel Lockout   │
└──────────────────────────────────────┘   │  • RBAC / AccessPolicyEngine    │
                                           │  • Hash-Chained PAM Audit Log   │
                                           └─────────────────────────────────┘
```

---

## 2. Layer 3 Protocol: `SecContext × ArxVault` JIT Agent Broker

### Lease Endpoint — `POST /api/v1/agent-broker/lease` (ArxVault)
Authenticated via Laravel Sanctum (`auth:sanctum`, `active`, `throttle:api`, `audit_request`).

**Request JSON:**
```json
{
  "secret_uuid": "11111111-1111-1111-1111-111111111111",
  "agent_id": "seccontext-proxy:github-mcp",
  "tool_name": "list_pull_requests",
  "abom_sha256": "<64-hex SHA-256 of pinned MCP tool schema>",
  "firewall_verdict": "clean",
  "flight_recorder_hash": "<SHA-256 head hash of SecContext Flight Recorder>",
  "ttl_seconds": 30
}
```

**Hard Security Invariants Enforced on Every Request:**
1. **Firewall Clean Gate:** Any `firewall_verdict != "clean"` is rejected (`403`, `reason: firewall_not_clean`).
2. **Tier-0 Crown Jewel Lockout:** Secrets with `tier === 0` (Domain Admins, root keys, master KEKs) are **permanently excluded** from AI agent brokering (`403`, `reason: tier0_excluded_from_ai_agents`).
3. **RBAC / Active Access Gate:** Verified through `AccessPolicyEngineInterface::hasActiveAccess($user, $secret)` (`403`, `reason: no_active_access`).
4. **No-Store Response & Short TTL:** `ttl_seconds` is strictly clamped to `5–60s`; response carries `Cache-Control: no-store, private`.
5. **Dual-Sided Cryptographic Audit Trail:** Both ArxVault (`agent.jit_lease_issued` / `agent.jit_lease_denied` / `agent.jit_lease_revoked`) and SecContext (`vault_jit_lease_issued` / `vault_jit_lease_revoked` / `vault_secret_echo_scrubbed`) record the same `lease_id`, `abom_sha256`, and `flight_recorder_hash`.

### Revoke Endpoint — `POST /api/v1/agent-broker/revoke` (ArxVault)
```json
{ "lease_id": "jit_<uuid>" }
```
Immediately invalidates the cached lease and writes `agent.jit_lease_revoked` into ArxVault's hash-chained audit log.

---

## 3. Distribution & Deployment Matrix

| Channel | File / Artifact | Purpose |
|---|---|---|
| **PyPI Package (`v2.0.0`)** | `pyproject.toml` + `.github/workflows/release.yml` | `pip install "seccontext[mcp]"` via OIDC Trusted Publishing on `v*` tag |
| **Hardened Docker Container** | `Dockerfile` + `docker-compose.yml` | Non-root UID `10001`, `read_only: true`, `/api/health` probe, GHCR auto-push |
| **GitHub Action PR Gate** | `action.yml` + `seccontext/ci_report.py` | `uses: TheSecuredAnalyst/seccontext@v2` — blocks CISA KEV & prompt injection in PRs |
| **CI Self-Check Gate** | `.github/workflows/ci.yml` | Runs `pytest` + `seccontext self-check` across Python 3.10 / 3.11 / 3.12 |
| **Landing & USD Pricing Page** | `docs/index.html` (`seccontext.arxamani.com`) | Interactive firewall playground, token ROI calculator, `$0 / $199 / $1,500` USD tiers |

---

## 4. Verification Commands

```bash
# SecContext (Python) — 63 automated tests + 100% firewall immunity check
cd "~/Projects/security tools/seccontext"
.venv/bin/pytest -v
.venv/bin/python -m seccontext self-check
.venv/bin/python -m seccontext --db /tmp/seccontext_v2.db demo
.venv/bin/python -m seccontext --db /tmp/seccontext_v2.db verify-ledger

# ArxVault (Laravel) — JIT Agent Broker API security tests
cd ~/Projects/security_vault
php artisan test tests/Feature/Api/AgentBrokerApiTest.php tests/Feature/Api/SecretApiTest.php
```
