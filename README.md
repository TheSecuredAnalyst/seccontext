# SecContext

**Budgeted, de-duplicated, provenance-carrying security context for AI assistants and local models.**

Security tools produce far more output than a language model should read. Feeding raw scanner
files to an AI wastes tokens, buries the issues that matter, and puts text controlled by the
scanned systems straight into the model's context. SecContext sits in between:

- **Reads** SecSuite JSON exports, SecSuite's database (read-only), SecSuite host audits, and **SARIF** from other scanners.
- **De-duplicates** repeat sightings into one item with a count, keeps the worse severity, and records where each sighting came from.
- **Correlates** with SecSuite's community rules when SecSuite is installed (optional).
- **Packs** answers into a token budget you choose: worst first, never over budget, and a footer that says what was left out and how to ask for it.
- **Treats scanner text as untrusted**: control characters and ANSI stripped, length bounded, always quoted, and text that appears to address an AI is flagged.
- **Serves** it through a read-only MCP server, a CLI, and `ask` for local models via Ollama — nothing leaves the machine.

Defensive by design: SecContext never runs scans, never touches targets, and its MCP tools are all read-only.

## Quick start

```bash
pip install -e ".[mcp]"            # add ".[mcp,secsuite]" for correlation
seccontext ingest ~/.secsuite/audit_reports/latest_findings.json ~/.secsuite/secsuite.db scan.sarif
seccontext overview -b 1500         # what an AI sees first
seccontext search redis
seccontext show eb730ea5            # one item in full, with provenance
seccontext ask "What should I fix first?" -m llama3.1
seccontext savings
```

### MCP

```json
{ "mcpServers": { "seccontext": { "command": "seccontext", "args": ["mcp"] } } }
```

Tools: `security_overview`, `search_findings`, `host_findings`, `list_correlations`, `get_finding` — each takes a token `budget`.

## Token savings — measured, not promised

On a real SecSuite host audit plus an orchestrator database (38 findings), the overview was
**~3× smaller** than the raw output. That is the floor: at this size the overview shows almost
everything. The overview stays the same size however large the scans get, so the ratio grows
with the volume of scanner output. `seccontext savings` reports the figure for your own data.

A local `llama3.1` answered "what should I fix first?" from **380 tokens** of context, citing findings by id.

## Licence

AGPL-3.0-or-later. Commercial licences are available for organisations that cannot use AGPL
code — contact via [TheSecuredAnalyst](https://github.com/TheSecuredAnalyst).
