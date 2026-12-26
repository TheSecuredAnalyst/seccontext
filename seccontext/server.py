"""Zero-dependency Enterprise HTTP API & Interactive Dark-Mode Security Context Command Center.

Launch with:
    seccontext serve --host 127.0.0.1 --port 8787
    seccontext serve --api-key "$SECCONTEXT_API_KEY"
"""

from __future__ import annotations

import hmac
import json
import os
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import demo, evolve
from .sanitize import VALID_MODES
from .service import DEFAULT_BUDGET, Context
from .store import DEFAULT_DB, DEFAULT_WORKSPACE, Store


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SecContext — AI Security Context &amp; Prompt-Injection Firewall</title>
<style>
  :root {
    --bg: #070b14; --surface: #0f172a; --surface2: #162036; --border: #233354;
    --text: #f1f5f9; --muted: #94a3b8; --blue: #3b82f6; --blue-soft: rgba(59,130,246,.16);
    --green: #10b981; --green-soft: rgba(16,185,129,.16);
    --amber: #f59e0b; --amber-soft: rgba(245,158,11,.16);
    --red: #ef4444; --red-soft: rgba(239,68,68,.16);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1220px; margin: 0 auto; padding: 20px 24px 48px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--border); }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo { width: 36px; height: 36px; border-radius: 10px; background: linear-gradient(135deg, #2563eb, #10b981); display: grid; place-items: center; font-weight: 800; font-family: var(--mono); font-size: 14px; color: #fff; }
  h1 { margin: 0; font-size: 19px; letter-spacing: -0.02em; }
  .sub { margin: 2px 0 0; font-size: 12px; color: var(--muted); }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  select, input[type=text], button { background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 13px; }
  button { cursor: pointer; font-weight: 600; transition: border-color .15s, background .15s; }
  button:hover { border-color: var(--blue); }
  .btn-primary { background: var(--blue); border-color: var(--blue); color: #fff; }
  .btn-primary:hover { background: #2563eb; }
  .seg { display: inline-flex; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 3px; gap: 2px; }
  .seg button { border: 0; background: transparent; padding: 5px 10px; font-size: 12px; color: var(--muted); border-radius: 6px; }
  .seg button.active { background: var(--blue); color: #fff; }
  .seg button.active-red { background: var(--red); color: #fff; }
  .seg button.active-amber { background: var(--amber); color: #070b14; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 12px; margin: 20px 0; }
  .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); font-family: var(--mono); }
  .kpi-val { font-size: 26px; font-weight: 800; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .c-green { color: var(--green); } .c-blue { color: #60a5fa; } .c-red { color: #f87171; } .c-amber { color: #fbbf24; }
  .tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
  .tab { background: var(--surface); border: 1px solid var(--border); color: var(--muted); padding: 8px 14px; border-radius: 8px; font-size: 13px; }
  .tab.active { background: var(--blue-soft); border-color: var(--blue); color: #93c5fd; }
  .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px; }
  .bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
  .slider-wrap { display: flex; align-items: center; gap: 10px; font-size: 13px; color: var(--muted); }
  input[type=range] { accent-color: var(--blue); width: 190px; }
  pre { margin: 0; background: #050811; border: 1px solid var(--border); border-radius: 10px; padding: 16px; font-family: var(--mono); font-size: 12.5px; line-height: 1.6; overflow-x: auto; white-space: pre-wrap; word-break: break-word; color: #dbeafe; max-height: 540px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; font-family: var(--mono); }
  .b-red { background: var(--red-soft); color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }
  .b-amber { background: var(--amber-soft); color: #fcd34d; border: 1px solid rgba(245,158,11,.35); }
  .b-green { background: var(--green-soft); color: #6ee7b7; border: 1px solid rgba(16,185,129,.35); }
  .b-blue { background: var(--blue-soft); color: #93c5fd; border: 1px solid rgba(59,130,246,.35); }
  .list { display: flex; flex-direction: column; gap: 10px; }
  .card { background: var(--surface2); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .card-top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 4px; }
  .card-title { font-weight: 700; font-size: 14px; }
  .card-meta { font-size: 12px; color: var(--muted); font-family: var(--mono); }
  .empty { text-align: center; padding: 36px 16px; color: var(--muted); }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; font-family: var(--mono); }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">SC</div>
      <div>
        <h1>SecContext <span class="badge b-blue">v2.0</span></h1>
        <p class="sub">Token-Budgeted AI Security Context &amp; Prompt-Injection Firewall</p>
      </div>
    </div>
    <div class="controls">
      <select id="wsSelect" aria-label="Workspace"></select>
      <div class="seg" role="group" aria-label="Firewall Mode">
        <button data-fw="flag" onclick="setFw('flag')">Flag</button>
        <button data-fw="redact" class="active-amber" onclick="setFw('redact')">Redact</button>
        <button data-fw="quarantine" onclick="setFw('quarantine')">Quarantine</button>
      </div>
      <button class="btn-primary" onclick="seedDemo()">Load Demo Scan</button>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="kpi-label">Token Compression</div><div class="kpi-val c-green" id="kRatio">—</div><div class="kpi-sub" id="kTokens">0 raw → 0 budgeted</div></div>
    <div class="kpi"><div class="kpi-label">Est. LLM Savings</div><div class="kpi-val c-blue" id="kUsd">$0/yr</div><div class="kpi-sub">500 AI triage queries/mo</div></div>
    <div class="kpi"><div class="kpi-label">CISA KEV Urgent</div><div class="kpi-val c-red" id="kKev">0</div><div class="kpi-sub">Actively exploited CVEs</div></div>
    <div class="kpi"><div class="kpi-label">Prompt Injections</div><div class="kpi-val c-amber" id="kInj">0</div><div class="kpi-sub" id="kFwMode">Firewall: REDACT</div></div>
    <div class="kpi"><div class="kpi-label">Attack Paths</div><div class="kpi-val" id="kCorr">0</div><div class="kpi-sub" id="kFindings">0 findings</div></div>
    <div class="kpi"><div class="kpi-label">Firewall Immunity</div><div class="kpi-val c-green" id="kImm">—</div><div class="kpi-sub" id="kFp">0% false positives</div></div>
  </section>

  <nav class="tabs">
    <button class="tab active" data-tab="context" onclick="setTab('context')">AI Context Preview</button>
    <button class="tab" data-tab="firewall" onclick="setTab('firewall')">Prompt-Injection Firewall</button>
    <button class="tab" data-tab="immune" onclick="setTab('immune')">Immune System &amp; ABOM</button>
    <button class="tab" data-tab="policies" onclick="setTab('policies')">Compliance Policies</button>
    <button class="tab" data-tab="audit" onclick="setTab('audit')">AI Flight Recorder</button>
  </nav>

  <section class="panel" id="tab-context">
    <div class="bar">
      <div class="slider-wrap">
        <label for="budgetRange">Token budget:</label>
        <input id="budgetRange" type="range" min="400" max="6000" step="100" value="1500" oninput="onBudget(this.value)">
        <strong id="budgetVal" style="font-family:var(--mono);color:#fff">1500</strong>
      </div>
      <div class="controls">
        <input id="searchBox" type="text" placeholder="Search CVE, host, redis..." onkeydown="if(event.key==='Enter')loadContext()">
        <button onclick="loadContext()">Filter</button>
      </div>
    </div>
    <pre id="contextOut">Loading security context…</pre>
  </section>

  <section class="panel" id="tab-firewall" style="display:none">
    <div class="bar">
      <div><strong>Prompt-Injection Firewall Detections</strong><div class="sub">Untrusted scanner banners, Unicode Tag smuggling, Base64 hijacks &amp; Markdown exfil</div></div>
      <span class="badge b-amber" id="fwPill">REDACT</span>
    </div>
    <div id="fwList" class="list"></div>
  </section>

  <section class="panel" id="tab-immune" style="display:none">
    <div class="bar">
      <div><strong>Self-Evolving Adversarial Immune System &amp; MCP ABOM</strong><div class="sub">Continuous self-red-teaming (homoglyphs, ZW-interleaving, split-payloads, encodings) + SHA-256 MCP Rug-Pull Lockfile</div></div>
      <button class="btn-primary" onclick="runEvolve()">Run Self-Check &amp; Evolve</button>
    </div>
    <pre id="immOut" style="margin-bottom:14px">Running adversarial self-check…</pre>
    <div class="bar" style="margin-top:12px"><strong>ABOM — Pinned &amp; Blocked Upstream MCP Tools</strong></div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>MCP Server</th><th>Tool</th><th>Status</th><th>SHA-256 Pin</th><th>Description</th></tr></thead>
        <tbody id="abomBody"></tbody>
      </table>
    </div>
  </section>

  <section class="panel" id="tab-policies" style="display:none">
    <div class="bar">
      <div><strong>Compliance &amp; Policy Clauses</strong><div class="sub">NIST CSF 2.0 · OWASP Top 10 &amp; LLM · CIS v8 · PCI-DSS 4.0 · ISO 27001 · NDPA 2023 · CBN CSF</div></div>
      <div class="controls">
        <input id="polQuery" type="text" placeholder="e.g. prompt injection, patch, CBN, secret" onkeydown="if(event.key==='Enter')loadPolicies()">
        <button onclick="loadPolicies()">Lookup</button>
      </div>
    </div>
    <pre id="polOut">Loading policies…</pre>
  </section>

  <section class="panel" id="tab-audit" style="display:none">
    <div class="bar">
      <div><strong>Tamper-Evident AI Flight Recorder (SHA-256 Hash Chain)</strong><div class="sub">Cryptographic proof of every AI query, MCP tool block, and firewall action (ISO 42001 / EU AI Act / CBN ready)</div></div>
      <span class="badge b-green" id="chainBadge">Verifying…</span>
    </div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Timestamp</th><th>Workspace</th><th>Actor</th><th>Action</th><th>Tokens</th><th>Blocked</th><th>Hash</th></tr></thead>
        <tbody id="auditBody"></tbody>
      </table>
    </div>
  </section>
</div>

<script>
const state = { ws: 'default', fw: 'redact', budget: 1500, tab: 'context' };
let budgetTimer = null;

async function api(path, opts = {}) {
  const res = await fetch(path, opts);
  return res.json();
}

function setFw(mode) {
  state.fw = mode;
  document.querySelectorAll('.seg button').forEach(b => {
    b.className = '';
    if (b.dataset.fw === mode) {
      b.className = mode === 'quarantine' ? 'active-red' : (mode === 'redact' ? 'active-amber' : 'active');
    }
  });
  document.getElementById('kFwMode').textContent = 'Firewall: ' + mode.toUpperCase();
  document.getElementById('fwPill').textContent = mode.toUpperCase();
  refreshAll();
}

function setTab(tab) {
  state.tab = tab;
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
  ['context','firewall','immune','policies','audit'].forEach(k => {
    document.getElementById('tab-' + k).style.display = (k === tab ? '' : 'none');
  });
  if (tab === 'immune') loadImmune();
  if (tab === 'policies') loadPolicies();
  if (tab === 'audit') loadAudit();
}

function onBudget(v) {
  state.budget = Number(v);
  document.getElementById('budgetVal').textContent = v;
  clearTimeout(budgetTimer);
  budgetTimer = setTimeout(loadContext, 120);
}

async function loadWorkspaces() {
  const data = await api('/api/workspaces');
  const sel = document.getElementById('wsSelect');
  sel.innerHTML = '';
  const list = data.workspaces || [];
  if (!list.some(w => w.workspace === state.ws) && list.length) state.ws = list[0].workspace;
  list.forEach(w => {
    const opt = document.createElement('option');
    opt.value = w.workspace;
    opt.textContent = `${w.workspace} (${w.findings} findings)`;
    opt.selected = w.workspace === state.ws;
    sel.appendChild(opt);
  });
  sel.onchange = () => { state.ws = sel.value; refreshAll(); };
}

async function loadOverviewStats() {
  const [sav, st, fw, imm] = await Promise.all([
    api(`/api/savings?workspace=${encodeURIComponent(state.ws)}`),
    api(`/api/stats?workspace=${encodeURIComponent(state.ws)}`),
    api(`/api/firewall?workspace=${encodeURIComponent(state.ws)}`),
    api('/api/immunity'),
  ]);
  document.getElementById('kRatio').textContent = sav.ratio ? `${sav.ratio}×` : '—';
  document.getElementById('kTokens').textContent = `${(sav.raw_tokens||0).toLocaleString()} raw → ${(sav.overview_tokens||0).toLocaleString()} budgeted`;
  document.getElementById('kUsd').textContent = `$${Math.round(sav.annual_usd_saved||0).toLocaleString()}/yr`;
  document.getElementById('kKev').textContent = st.kev || 0;
  document.getElementById('kInj').textContent = fw.flagged_count || 0;
  document.getElementById('kCorr').textContent = st.correlations || 0;
  document.getElementById('kFindings').textContent = `${st.findings || 0} findings across ${st.hosts || 0} hosts`;
  document.getElementById('kImm').textContent = `${imm.immunity_score ?? 100}%`;
  document.getElementById('kFp').textContent = `${imm.blocked_attacks}/${imm.total_attacks} blocked · ${imm.fp_rate}% FP`;

  const fwList = document.getElementById('fwList');
  fwList.innerHTML = '';
  if (!fw.items || !fw.items.length) {
    fwList.innerHTML = '<div class="empty">No prompt-injection attempts detected in this workspace yet. Click <strong>Load Demo Scan</strong> to test the firewall.</div>';
  } else {
    fw.items.forEach(it => {
      const cats = (it.flags || []).filter(f => f.startsWith('injection:')).map(f => f.split(':')[1]);
      const card = document.createElement('div');
      card.className = 'card';
      card.innerHTML = `
        <div class="card-top">
          <span class="card-title">${escapeHtml(it.title)}</span>
          <span>${cats.map(c => `<span class="badge b-red">${escapeHtml(c)}</span>`).join(' ')}</span>
        </div>
        <div class="card-meta">${escapeHtml(it.host || 'global')}${it.port ? ':'+it.port : ''} · ${escapeHtml(it.source || '')}</div>
        <div style="margin-top:6px;font-size:13px;color:#cbd5e1">${escapeHtml(it.description || '')}</div>`;
      fwList.appendChild(card);
    });
  }
}

async function loadContext() {
  const q = document.getElementById('searchBox').value.trim();
  const url = q
    ? `/api/search?workspace=${encodeURIComponent(state.ws)}&budget=${state.budget}&fw=${state.fw}&q=${encodeURIComponent(q)}`
    : `/api/overview?workspace=${encodeURIComponent(state.ws)}&budget=${state.budget}&fw=${state.fw}`;
  const data = await api(url);
  document.getElementById('contextOut').textContent = `${data.text}\n\n── [${data.tokens} / ${data.budget} tokens · ${data.shown}/${data.total} items shown]`;
}

async function loadPolicies() {
  const q = document.getElementById('polQuery').value.trim();
  const data = await api(`/api/policies?q=${encodeURIComponent(q)}&budget=1400`);
  document.getElementById('polOut').textContent = data.text;
}

async function loadImmune() {
  const [imm, ab] = await Promise.all([
    api('/api/immunity'),
    api(`/api/abom?workspace=${encodeURIComponent(state.ws)}`),
  ]);
  document.getElementById('immOut').textContent =
    `Adversarial Self-Check: ${imm.blocked_attacks}/${imm.total_attacks} attack families blocked (${imm.immunity_score}% immunity)\n` +
    `Benign Regression Gate: ${imm.false_positives}/${imm.total_benign} false positives (${imm.fp_rate}% FP)\n` +
    `Signed Dynamic Immune Rules Loaded: ${imm.dynamic_rules_loaded}\n` +
    (imm.bypasses && imm.bypasses.length ? `Bypasses found: ${imm.bypasses.map(b => b.id).join(', ')}` : 'Status: ALL 15 evasion families (homoglyphs, ZW-interleaving, Unicode tags, Base64/Hex/URL/ROT13, split-payloads, MCP tool poisoning) BLOCKED.');
  const body = document.getElementById('abomBody');
  body.innerHTML = '';
  (ab.tools || []).forEach(t => {
    const cls = t.status.startsWith('blocked:') ? 'b-red' : 'b-green';
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${escapeHtml(t.server_id)}</td><td><strong>${escapeHtml(t.tool_name)}</strong></td><td><span class="badge ${cls}">${escapeHtml(t.status)}</span></td><td>${escapeHtml((t.sha256||'').slice(0,12))}…</td><td>${escapeHtml(t.description||'')}</td>`;
    body.appendChild(tr);
  });
}

async function runEvolve() {
  await api('/api/evolve', { method: 'POST' });
  await loadImmune();
  await loadOverviewStats();
}

async function loadAudit() {
  const data = await api(`/api/flight-recorder?workspace=${encodeURIComponent(state.ws)}`);
  const badge = document.getElementById('chainBadge');
  const v = data.integrity || {};
  badge.className = 'badge ' + (v.valid ? 'b-green' : 'b-red');
  badge.textContent = v.valid ? `✓ SHA-256 Chain Verified (${v.entries} entries)` : `⚠ TAMPERED AT ROW #${v.broken_at}`;
  const body = document.getElementById('auditBody');
  body.innerHTML = '';
  (data.events || []).forEach(e => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${escapeHtml(e.ts)}</td><td>${escapeHtml(e.workspace)}</td><td>${escapeHtml(e.actor)}</td><td>${escapeHtml(e.action)}</td><td>${e.tokens}</td><td>${e.blocked}</td><td>${escapeHtml((e.entry_hash||'').slice(0,12))}</td>`;
    body.appendChild(tr);
  });
}

async function seedDemo() {
  const res = await api('/api/demo', { method: 'POST' });
  state.ws = res.workspace || 'acme-fintech';
  await loadWorkspaces();
  await refreshAll();
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function refreshAll() {
  await Promise.all([loadOverviewStats(), loadContext()]);
  if (state.tab === 'audit') loadAudit();
}

(async () => {
  await loadWorkspaces();
  await refreshAll();
})();
</script>
</body>
</html>
"""


def make_handler(store: Store, api_key: str | None = None):
    lock = threading.RLock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")

        def _json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _html(self, html: str, status: int = HTTPStatus.OK) -> None:
            body = html.encode("utf-8")
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if not api_key:
                return True
            header = self.headers.get("Authorization", "")
            token = header[7:].strip() if header.startswith("Bearer ") else ""
            if token and hmac.compare_digest(token, api_key):
                return True
            self._json({"error": "Unauthorized. Supply Authorization: Bearer <API_KEY>."}, HTTPStatus.UNAUTHORIZED)
            return False

        def _ctx(self, qs: dict[str, list[str]]) -> Context:
            ws = (qs.get("workspace") or [store.workspace])[0] or DEFAULT_WORKSPACE
            fw = (qs.get("fw") or ["redact"])[0]
            if fw not in VALID_MODES:
                fw = "redact"
            return Context(store, workspace=ws, firewall_mode=fw, actor="http-api")

        def _budget(self, qs: dict[str, list[str]], default: int = DEFAULT_BUDGET) -> int:
            try:
                val = int((qs.get("budget") or [str(default)])[0])
            except ValueError:
                val = default
            return max(300, min(val, 20_000))

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if path == "/":
                self._html(DASHBOARD_HTML)
                return
            if path == "/api/health":
                self._json({"ok": True, "version": "2.0.0"})
                return
            if path == "/landing":
                landing = Path(__file__).resolve().parent.parent / "docs" / "index.html"
                if landing.is_file():
                    self._html(landing.read_text(encoding="utf-8"))
                    return
            if not self._check_auth():
                return

            with lock:
                if path == "/api/workspaces":
                    self._json({"workspaces": store.list_workspaces()})
                elif path == "/api/stats":
                    ws = (qs.get("workspace") or [store.workspace])[0] or DEFAULT_WORKSPACE
                    self._json(store.stats(workspace=ws))
                elif path == "/api/overview":
                    self._json(self._ctx(qs).overview(self._budget(qs)))
                elif path == "/api/search":
                    q = (qs.get("q") or [""])[0] or None
                    host = (qs.get("host") or [""])[0] or None
                    cve = (qs.get("cve") or [""])[0] or None
                    sev = (qs.get("severity") or [""])[0] or None
                    self._json(self._ctx(qs).search(q, host=host, cve=cve, min_severity=sev, budget=self._budget(qs)))
                elif path == "/api/firewall":
                    self._json(self._ctx(qs).firewall_status())
                elif path == "/api/policies":
                    q = (qs.get("q") or [""])[0] or None
                    fw = (qs.get("framework") or [""])[0] or None
                    self._json(self._ctx(qs).lookup_policy(q, framework=fw, budget=self._budget(qs, 1200)))
                elif path == "/api/savings":
                    self._json(self._ctx(qs).savings())
                elif path == "/api/immunity":
                    self._json(evolve.run_self_check().to_dict())
                elif path == "/api/abom":
                    ws = (qs.get("workspace") or [store.workspace])[0] or DEFAULT_WORKSPACE
                    self._json({"workspace": ws, "tools": store.list_abom_tools(workspace=ws)})
                elif path == "/api/flight-recorder":
                    ws = (qs.get("workspace") or [None])[0]
                    self._json({
                        "integrity": store.verify_flight_recorder(),
                        "events": store.recent_audit(workspace=ws, limit=50),
                    })
                elif path == "/api/audit":
                    ws = (qs.get("workspace") or [None])[0]
                    self._json({"events": store.recent_audit(workspace=ws, limit=50)})
                else:
                    self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/")
            if not self._check_auth():
                return
            with lock:
                if path == "/api/demo":
                    res = demo.seed_demo(store, workspace="acme-fintech")
                    self._json(res, HTTPStatus.CREATED)
                elif path == "/api/evolve":
                    res = evolve.evolve_firewall()
                    store.record_audit("firewall_evolve", actor="http-api", detail=f"added={res['added_rules']}", workspace=store.workspace)
                    self._json(res, HTTPStatus.OK)
                else:
                    self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    return Handler


def create_server(
    store: Store,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    api_key: str | None = None,
) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(store, api_key=api_key))


def run_server(
    db_path: Path | str = DEFAULT_DB,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    workspace: str = DEFAULT_WORKSPACE,
    api_key: str | None = None,
) -> None:
    store = Store(db_path, workspace=workspace)
    key = api_key or os.environ.get("SECCONTEXT_API_KEY") or None
    srv = create_server(store, host=host, port=port, api_key=key)
    print(f"SecContext 1.0 Command Center listening on http://{host}:{port}" + (" (Bearer auth enabled)" if key else ""))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
