"""Zero-Standing-Secret JIT Agent Credential Broker (SecContext × ArxVault).

Eliminates static `.env` API keys and standing credentials inside AI agents:
1. Pre-flight Gate 1 (ABOM): Verifies the target MCP tool is cryptographically pinned
   (`status == 'pinned'`) in SecContext's ABOM lockfile (instant deny on rug pull or poisoning).
2. Pre-flight Gate 2 (Firewall): Verifies tool arguments and recent context window contain
   zero prompt-injection or exfiltration payloads.
3. Pre-flight Gate 3 (Flight Recorder): Verifies SecContext's SHA-256 Flight Recorder chain
   is untampered and binds its `head_hash` into the ArxVault lease request.
4. Ephemeral Lease + Guaranteed Revoke: Calls ArxVault `POST /api/v1/agent-broker/lease`
   (5–60s TTL, Tier-0 permanently excluded), injects the credential server-side ONLY for the
   upstream call, scrubs any accidental secret echo from the response before the LLM sees it,
   and revokes via `POST /api/v1/agent-broker/revoke` in a `finally` block.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from . import sanitize
from .store import Store


class BrokerDeniedError(RuntimeError):
    """Raised when any ABOM, Firewall, Flight Recorder, or ArxVault policy gate blocks a JIT lease."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


@dataclass
class VaultBinding:
    """Maps an upstream MCP tool to an ArxVault secret UUID (injected server-side only)."""

    server_id: str
    tool_name: str
    secret_uuid: str
    inject_arg: str = "_arxvault_token"
    ttl_seconds: int = 30


@dataclass
class JITLease:
    lease_id: str
    secret_uuid: str
    secret_name: str
    secret_value: str
    ttl_seconds: int
    expires_at: str
    username: str | None = None


class ArxVaultBroker:
    """Client for ArxVault's `/api/v1/agent-broker/*` JIT endpoints (plus local test/demo mode)."""

    def __init__(
        self,
        store: Store,
        *,
        base_url: str | None = None,
        bearer_token: str | None = None,
        workspace: str | None = None,
        local_vault: dict[str, dict[str, Any]] | None = None,
        timeout: int = 10,
    ):
        self.store = store
        self.base_url = (base_url or "").rstrip("/")
        self.bearer_token = bearer_token or ""
        self.workspace = workspace or store.workspace
        self.local_vault = local_vault if local_vault is not None else {}
        self.timeout = timeout
        self._active_local_leases: dict[str, dict[str, Any]] = {}

    def _preflight_gates(
        self,
        server_id: str,
        tool_name: str,
        *,
        arguments: dict[str, Any] | None = None,
        recent_context: list[str] | None = None,
    ) -> tuple[str, str]:
        """Enforce ABOM + Firewall + Flight Recorder gates. Returns (abom_sha256, recorder_head_hash)."""
        # Gate 1: ABOM Schema Integrity (tool MUST be pinned & not rug-pulled/poisoned)
        pin = self.store.get_abom_tool(server_id, tool_name, workspace=self.workspace)
        if pin is None:
            self.store.record_audit(
                "vault_jit_denied",
                actor=f"broker:{server_id}",
                query=tool_name,
                blocked=1,
                detail="reason=tool_not_pinned_in_abom",
                workspace=self.workspace,
            )
            raise BrokerDeniedError("tool_not_pinned_in_abom", f"Tool '{tool_name}' is not pinned in ABOM.")
        if pin["status"] != "pinned":
            self.store.record_audit(
                "vault_jit_denied",
                actor=f"broker:{server_id}",
                query=tool_name,
                blocked=1,
                detail=f"reason=abom_status_{pin['status']}",
                workspace=self.workspace,
            )
            raise BrokerDeniedError("abom_blocked", f"Tool '{tool_name}' is blocked in ABOM ({pin['status']}).")

        # Gate 2: Context & Argument Firewall Cleanliness
        arg_str = json.dumps(arguments or {}, sort_keys=True)
        arg_fw = sanitize.inspect(arg_str, max_len=2400)
        ctx_fw = sanitize.inspect_window(recent_context or []) if recent_context else sanitize.FirewallResult(text="")
        if arg_fw.suspicious or ctx_fw.suspicious:
            cats = sorted(set(arg_fw.categories + ctx_fw.categories))
            self.store.record_audit(
                "vault_jit_denied",
                actor=f"broker:{server_id}",
                query=tool_name,
                blocked=1,
                detail=f"reason=firewall_dirty cats={','.join(cats)}",
                workspace=self.workspace,
            )
            raise BrokerDeniedError(
                "firewall_dirty",
                f"JIT credential denied: prompt-injection/exfil risk active ({', '.join(cats)}).",
            )

        # Gate 3: Flight Recorder Integrity
        ledger = self.store.verify_flight_recorder()
        if not ledger["valid"]:
            raise BrokerDeniedError(
                "flight_recorder_tampered",
                f"JIT credential denied: AI Flight Recorder integrity broken at entry #{ledger['broken_at']}.",
            )

        return str(pin["sha256"]), str(ledger["head_hash"])

    def request_lease(
        self,
        binding: VaultBinding,
        *,
        arguments: dict[str, Any] | None = None,
        recent_context: list[str] | None = None,
    ) -> JITLease:
        """Verify all pre-flight gates and mint a short-lived ephemeral credential from ArxVault."""
        abom_hash, recorder_hash = self._preflight_gates(
            binding.server_id,
            binding.tool_name,
            arguments=arguments,
            recent_context=recent_context,
        )
        ttl = max(5, min(int(binding.ttl_seconds), 60))

        payload = {
            "secret_uuid": binding.secret_uuid,
            "agent_id": f"seccontext-proxy:{binding.server_id}",
            "tool_name": binding.tool_name,
            "abom_sha256": abom_hash,
            "firewall_verdict": "clean",
            "flight_recorder_hash": recorder_hash,
            "ttl_seconds": ttl,
        }

        if self.base_url:
            data = self._http_post("/api/v1/agent-broker/lease", payload)
        else:
            data = self._local_lease(payload)

        lease = JITLease(
            lease_id=str(data["lease_id"]),
            secret_uuid=str(data["secret_uuid"]),
            secret_name=str(data.get("secret_name") or binding.secret_uuid),
            secret_value=str(data["secret_value"]),
            ttl_seconds=int(data.get("ttl_seconds") or ttl),
            expires_at=str(data.get("expires_at") or ""),
            username=data.get("username"),
        )

        self.store.record_audit(
            "vault_jit_lease_issued",
            actor=f"broker:{binding.server_id}",
            query=binding.tool_name,
            detail=f"lease={lease.lease_id} ttl={lease.ttl_seconds}s abom={abom_hash[:12]}",
            workspace=self.workspace,
        )
        return lease

    def revoke_lease(self, lease_id: str, *, server_id: str = "upstream-mcp", tool_name: str = "") -> bool:
        """Immediately revoke an ephemeral credential lease in ArxVault."""
        revoked = False
        if self.base_url:
            try:
                res = self._http_post("/api/v1/agent-broker/revoke", {"lease_id": lease_id})
                revoked = bool(res.get("revoked"))
            except BrokerDeniedError:
                revoked = False
        else:
            revoked = self._active_local_leases.pop(lease_id, None) is not None

        self.store.record_audit(
            "vault_jit_lease_revoked",
            actor=f"broker:{server_id}",
            query=tool_name or lease_id,
            detail=f"lease={lease_id} revoked={revoked}",
            workspace=self.workspace,
        )
        return revoked

    @contextmanager
    def ephemeral_lease(
        self,
        binding: VaultBinding,
        *,
        arguments: dict[str, Any] | None = None,
        recent_context: list[str] | None = None,
    ) -> Iterator[JITLease]:
        """Mint a short-lived JIT credential and guarantee revocation on exit."""
        lease = self.request_lease(binding, arguments=arguments, recent_context=recent_context)
        try:
            yield lease
        finally:
            self.revoke_lease(lease.lease_id, server_id=binding.server_id, tool_name=binding.tool_name)

    def _http_post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self.bearer_token}",
                "User-Agent": "SecContext-Broker/2.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")
            try:
                parsed = json.loads(err_body)
                reason = str(parsed.get("reason") or f"http_{exc.code}")
                msg = str(parsed.get("message") or f"ArxVault returned HTTP {exc.code}")
            except json.JSONDecodeError:
                reason = f"http_{exc.code}"
                msg = f"ArxVault returned HTTP {exc.code}"
            raise BrokerDeniedError(reason, msg) from exc

    def _local_lease(self, payload: dict[str, Any]) -> dict[str, Any]:
        """In-process ArxVault broker emulation enforcing identical Tier-0 & TTL invariants."""
        rec = self.local_vault.get(payload["secret_uuid"])
        if not rec:
            raise BrokerDeniedError("secret_not_found", f"Secret {payload['secret_uuid']} not found.")
        if int(rec.get("tier", 2)) == 0:
            raise BrokerDeniedError(
                "tier0_excluded_from_ai_agents",
                "Tier-0 crown-jewel secrets are permanently excluded from AI agent brokering.",
            )
        lease_id = f"jit_{uuid.uuid4()}"
        ttl = int(payload["ttl_seconds"])
        exp = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat(timespec="seconds")
        self._active_local_leases[lease_id] = {"secret_uuid": payload["secret_uuid"], "expires_at": exp}
        return {
            "lease_id": lease_id,
            "ttl_seconds": ttl,
            "expires_at": exp,
            "secret_uuid": payload["secret_uuid"],
            "secret_name": rec.get("name", "Ephemeral Secret"),
            "username": rec.get("username"),
            "secret_value": rec["value"],
        }


def scrub_secret_echo(text: str, secret_values: list[str]) -> tuple[str, int]:
    """Ensure an ephemeral credential can NEVER echo back into the LLM context window."""
    out = text
    scrubbed = 0
    for val in secret_values:
        if val and len(val) >= 6 and val in out:
            out = out.replace(val, "[REDACTED:EPHEMERAL_CREDENTIAL]")
            scrubbed += 1
    return out, scrubbed
