"""Agent Bill of Materials (ABOM) — cryptographic MCP tool schema pinning & rug-pull detection.

Pins canonical SHA-256 digests of every upstream MCP tool's name, description, and
inputSchema. Detects and blocks:
1. MCP Tool Poisoning (prompt injections or Unicode smuggling hidden inside tool descriptions/schemas)
2. Mid-Session / Update Rug Pulls (upstream tool description or schema silently mutating after pinning)
3. Unapproved Shadow Tools (when strict `auto_pin=False` enterprise mode is enabled)
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from . import sanitize
from .store import Store


def tool_digest(tool: dict[str, Any]) -> str:
    """Canonical SHA-256 digest of an MCP tool definition."""
    canonical = {
        "name": str(tool.get("name") or ""),
        "description": str(tool.get("description") or ""),
        "inputSchema": tool.get("inputSchema") or {},
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_tools(
    store: Store,
    server_id: str,
    tools: list[dict[str, Any]],
    *,
    auto_pin: bool = True,
    workspace: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify upstream MCP tool definitions against ABOM pins & the Prompt-Injection Firewall.

    Returns ``(allowed_tools, violations)``.
    """
    ws = workspace or store.workspace
    allowed: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "(unnamed)")
        desc = str(tool.get("description") or "")
        schema_str = json.dumps(tool.get("inputSchema") or {}, sort_keys=True)
        digest = tool_digest(tool)

        # 1. Inspect tool metadata for Tool Poisoning (invisible Unicode, prompt overrides, tool hijacks)
        fw = sanitize.inspect(f"{desc} {schema_str}", max_len=2400)
        if fw.suspicious:
            violation = {
                "type": "tool-poisoning",
                "server_id": server_id,
                "tool": name,
                "sha256": digest,
                "categories": fw.categories,
                "reason": f"Prompt injection / poisoning detected in tool metadata ({', '.join(fw.categories)})",
            }
            violations.append(violation)
            store.record_abom_status(server_id, name, digest, desc[:160], status="blocked:poisoned", workspace=ws)
            store.record_audit(
                "mcp_tool_poisoning_blocked",
                actor=f"proxy:{server_id}",
                query=name,
                blocked=1,
                detail=",".join(fw.categories),
                workspace=ws,
            )
            continue

        # 2. Compare canonical SHA-256 digest against pinned ABOM hash
        pinned = store.get_abom_tool(server_id, name, workspace=ws)
        if pinned is None:
            if not auto_pin:
                violation = {
                    "type": "unpinned-tool",
                    "server_id": server_id,
                    "tool": name,
                    "sha256": digest,
                    "reason": "Strict ABOM mode: tool is not in the approved lockfile",
                }
                violations.append(violation)
                store.record_audit(
                    "mcp_unpinned_tool_blocked",
                    actor=f"proxy:{server_id}",
                    query=name,
                    blocked=1,
                    detail=f"sha256={digest[:12]}",
                    workspace=ws,
                )
                continue
            store.record_abom_status(server_id, name, digest, desc[:160], status="pinned", workspace=ws)
            allowed.append(tool)
        elif pinned["status"].startswith("blocked:"):
            violations.append({
                "type": "previously-blocked",
                "server_id": server_id,
                "tool": name,
                "sha256": digest,
                "reason": f"Tool remains quarantined ({pinned['status']})",
            })
        elif pinned["sha256"] != digest:
            # RUG PULL DETECTED!
            violation = {
                "type": "rug-pull",
                "server_id": server_id,
                "tool": name,
                "expected_sha256": pinned["sha256"],
                "actual_sha256": digest,
                "reason": "Upstream MCP tool schema/description mutated after pinning (Rug Pull blocked)",
            }
            violations.append(violation)
            store.record_abom_status(server_id, name, pinned["sha256"], desc[:160], status="blocked:rug-pull", workspace=ws)
            store.record_audit(
                "mcp_rug_pull_blocked",
                actor=f"proxy:{server_id}",
                query=name,
                blocked=1,
                detail=f"expected={pinned['sha256'][:12]} actual={digest[:12]}",
                workspace=ws,
            )
        else:
            allowed.append(tool)

    return allowed, violations
