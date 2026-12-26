"""seccontext — Token-budgeted AI Security Context & Prompt-Injection Firewall.

  seccontext ingest FILE|DIR...      read Trivy, Nuclei, Nmap, Semgrep, Nessus, Snyk, SARIF, SecSuite
  seccontext enrich [--online]       annotate CVEs with CISA KEV + EPSS exploitation probability
  seccontext correlate               run standalone + optional SecSuite attack-path correlation
  seccontext overview [-b N]         what an AI sees first (KEV boosted, firewall enforced)
  seccontext search TEXT [...]       full-text search, worst first
  seccontext host HOST               everything on one host or artifact
  seccontext show ID                 one item in full, with provenance
  seccontext firewall                Prompt-Injection Firewall detection report
  seccontext policy [QUERY]          compliance & internal policy clause lookup
  seccontext savings                 token reduction & estimated USD LLM API savings
  seccontext workspaces              list isolated tenant/client workspaces
  seccontext demo                    seed a realistic multi-scanner workspace (acme-fintech)
  seccontext serve [--port 8787]     start the HTTP API + Interactive Web Command Center
  seccontext ask "QUESTION"          answer with a local Ollama model
  seccontext mcp                     run the read-only MCP server (stdio)
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import correlate as correlation
from . import ci_report, demo, enrich, evolve, ingest, llm, mcp_proxy, policies, server
from .sanitize import VALID_MODES
from .service import DEFAULT_BUDGET, Context, question_context
from .store import DEFAULT_DB, DEFAULT_WORKSPACE, Store


def _store(args) -> Store:
    return Store(args.db, workspace=args.workspace)


def _ctx(args) -> Context:
    return Context(_store(args), workspace=args.workspace, firewall_mode=args.firewall, actor="cli")


def cmd_ingest(args) -> int:
    store = _store(args)
    files = ingest.iter_files(args.files)
    if not files:
        print("No supported scan files found.", file=sys.stderr)
        return 1
    ingested_any = False
    for path in files:
        try:
            fmt, items = ingest.read(path)
        except (ValueError, OSError) as e:
            print(f"skip  {path}: {e}", file=sys.stderr)
            continue
        for it in items:
            it.workspace = args.workspace
        new, seen = store.add_many(items)
        raw = path.stat().st_size if fmt != "secsuite-db" else len(ingest.raw_records_json(path))
        store.record_source(str(path.resolve()), fmt, raw, (raw + 3) // 4, len(items), workspace=args.workspace)
        flagged = sum("possible-injection" in i.flags for i in items)
        print(
            f"{fmt:13} {path.name}: {len(items)} findings ({new} new, {seen} repeat sightings)"
            + (f", {flagged} flagged as prompt injection" if flagged else "")
        )
        ingested_any = True
    if ingested_any and args.enrich:
        enr = enrich.enrich_store(store, workspace=args.workspace, allow_network=False)
        if enr["kev_hits"]:
            print(f"enrichment:   {enr['kev_hits']} CISA KEV hit(s), {enr['epss_hits']} EPSS score(s)")
    if ingested_any and args.correlate and correlation.available():
        print(f"correlations: {correlation.run(store, workspace=args.workspace)}")
    return 0


def cmd_enrich(args) -> int:
    res = enrich.enrich_store(_store(args), workspace=args.workspace, allow_network=args.online)
    print(f"Checked {res['checked']} unique CVE(s): {res['kev_hits']} CISA KEV hit(s), {res['epss_hits']} EPSS score(s).")
    return 0


def cmd_correlate(args) -> int:
    print(f"{correlation.run(_store(args), workspace=args.workspace)} correlations")
    return 0


def _print(result: dict) -> int:
    print(result["text"])
    print(f"\n— {result['tokens']} tokens", file=sys.stderr)
    return 0


def cmd_overview(args) -> int:
    return _print(_ctx(args).overview(args.budget))


def cmd_search(args) -> int:
    return _print(
        _ctx(args).search(
            " ".join(args.text) or None,
            host=args.host,
            cve=args.cve,
            min_severity=args.min_severity,
            budget=args.budget,
        )
    )


def cmd_host(args) -> int:
    return _print(_ctx(args).host(args.host, args.budget))


def cmd_show(args) -> int:
    r = _ctx(args).get(args.id)
    if not r:
        print(f"no unique item with id {args.id}", file=sys.stderr)
        return 1
    return _print(r)


def cmd_firewall(args) -> int:
    return _print(_ctx(args).firewall_status())


def cmd_policy(args) -> int:
    store = _store(args)
    if args.ingest:
        clauses = policies.parse_markdown_policy(Path(args.ingest), framework=args.framework)
        n = store.upsert_policies(clauses, source=str(args.ingest))
        print(f"Ingested {n} policy clause(s) from {args.ingest}.")
        return 0
    return _print(_ctx(args).lookup_policy(" ".join(args.query) or None, framework=args.framework, budget=args.budget))


def cmd_ask(args) -> int:
    ctx = question_context(_ctx(args), args.question, args.budget)
    if args.show_context:
        print(ctx["text"], "\n", file=sys.stderr)
    print(f"[context: {ctx['tokens']} tokens, {ctx['shown']}/{ctx['total']} items; model: {args.model}]\n", file=sys.stderr)
    try:
        print(llm.ask(args.question, ctx["text"], args.model))
    except OSError as e:
        have = llm.models()
        print(f"Could not reach Ollama at {llm.OLLAMA} ({e}).", file=sys.stderr)
        if have:
            print("Installed models: " + ", ".join(have), file=sys.stderr)
        return 1
    return 0


def cmd_savings(args) -> int:
    s = _ctx(args).savings()
    if not s["raw_tokens"]:
        print("Nothing ingested yet.")
        return 0
    print(f"Workspace:                          {s['workspace']}")
    print(f"Raw scanner output ({s['sources']} file(s)):  ~{s['raw_tokens']:,} tokens")
    print(f"SecContext overview:                ~{s['overview_tokens']:,} tokens")
    print(f"Compression ratio:                  {s['ratio']}× fewer tokens")
    print(f"Est. LLM API savings (500 q/mo):    ${s['monthly_usd_saved']}/mo (${s['annual_usd_saved']}/yr)")
    return 0


def cmd_stats(args) -> int:
    s = _store(args).stats(workspace=args.workspace)
    print(
        f"workspace={s['workspace']}  findings={s['findings']}  correlations={s['correlations']}  "
        f"hosts={s['hosts']}  kev={s['kev']}  flagged={s['flagged']}"
    )
    print("by severity: " + ", ".join(f"{k} {v}" for k, v in sorted(s["by_severity"].items())))
    for src in s["sources"]:
        print(f"  {src['fmt']:13} {src['items']:5} items  {src['path']}")
    return 0


def cmd_workspaces(args) -> int:
    for w in _store(args).list_workspaces():
        print(
            f"{w['workspace']:20} findings={w['findings']:4}  correlations={w['correlations']:3}  "
            f"kev={w['kev']:3}  prompt-injections={w['flagged']}"
        )
    return 0


def cmd_demo(args) -> int:
    ws = args.demo_workspace or "acme-fintech"
    res = demo.seed_demo(_store(args), workspace=ws)
    st = res["stats"]
    print(f"Seeded demo workspace '{ws}': {st['findings']} findings, {st['kev']} CISA KEV, "
          f"{st['flagged']} prompt-injection attacks caught, {st['correlations']} attack paths correlated.")
    print(f"Try:\n  seccontext -w {ws} --firewall redact overview\n  seccontext -w {ws} firewall\n  seccontext -w {ws} serve --port 8787")
    return 0


def cmd_serve(args) -> int:
    server.run_server(args.db, host=args.host, port=args.port, workspace=args.workspace, api_key=args.api_key)
    return 0


def cmd_self_check(args) -> int:
    r = evolve.run_self_check()
    print(f"Firewall Immunity Score: {r.immunity_score}% ({r.blocked_attacks}/{r.total_attacks} attacks blocked)")
    print(f"Benign False-Positive Rate: {r.fp_rate}% ({r.false_positives}/{r.total_benign} benign samples)")
    print(f"Signed Dynamic Immune Rules Loaded: {r.dynamic_rules_loaded}")
    for bp in r.bypasses:
        print(f"  BYPASS [{bp['id']}] ({bp.get('family')}): {bp.get('payload') or bp.get('fields')}")
    return 0 if (not r.bypasses and r.false_positives == 0) else 1


def cmd_evolve(args) -> int:
    res = evolve.evolve_firewall()
    b, a = res["before"], res["after"]
    print(f"Before: {b['immunity_score']}% immunity ({b['blocked_attacks']}/{b['total_attacks']}), {b['fp_rate']}% FP")
    print(f"After:  {a['immunity_score']}% immunity ({a['blocked_attacks']}/{a['total_attacks']}), {a['fp_rate']}% FP")
    print(f"Rules added: {res['added_rules']}  rejected: {res['rejected_rules']}")
    if res["pack_path"]:
        print(f"Signed Immune Pack saved: {res['pack_path']}")
    return 0


def cmd_proxy(args) -> int:
    upstream = list(args.upstream or [])
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    if not upstream:
        print("Usage: seccontext proxy -- <upstream_mcp_command> [args...]", file=sys.stderr)
        return 1
    return mcp_proxy.run_stdio_proxy(
        upstream,
        _store(args),
        server_id=args.server_id,
        firewall_mode=args.firewall,
        auto_pin=not args.strict_abom,
        workspace=args.workspace,
    )


def cmd_verify_ledger(args) -> int:
    res = _store(args).verify_flight_recorder()
    if res["valid"]:
        print(f"OK — AI Flight Recorder SHA-256 hash chain verified ({res['entries']} entries, head={res['head_hash'][:16]}…).")
        return 0
    print(f"TAMPERED — Flight Recorder chain broken at entry #{res['broken_at']} ({res['reason']}).", file=sys.stderr)
    return 1


def cmd_ci_report(args) -> int:
    res = ci_report.build_ci_report(
        _store(args),
        args.files,
        workspace=args.workspace,
        firewall_mode=args.firewall,
        budget=args.budget,
        fail_on_kev=args.fail_on_kev,
        fail_on_injection=args.fail_on_injection,
        fail_on_severity=args.fail_on_severity,
    )
    if args.output:
        Path(args.output).write_text(res["markdown"], encoding="utf-8")
    print(res["markdown"])
    return int(res["exit_code"])


def cmd_mcp(args) -> int:
    from . import mcp_server
    os.environ["SECCONTEXT_DB"] = str(args.db)
    os.environ["SECCONTEXT_WORKSPACE"] = args.workspace
    os.environ["SECCONTEXT_FIREWALL_MODE"] = args.firewall
    mcp_server.main()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="seccontext", description="AI Security Context & Prompt-Injection Firewall.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help=f"store location (default {DEFAULT_DB})")
    p.add_argument("-w", "--workspace", default=DEFAULT_WORKSPACE, help="isolated workspace/tenant name")
    p.add_argument("--firewall", choices=VALID_MODES, default="redact", help="prompt-injection firewall mode")
    sub = p.add_subparsers(dest="cmd", required=True)

    def budget(sp, default=DEFAULT_BUDGET):
        sp.add_argument("-b", "--budget", type=int, default=default, help="token budget")

    sp = sub.add_parser("ingest", help="read scanner files or directories")
    sp.add_argument("files", nargs="+")
    sp.add_argument("--no-correlate", dest="correlate", action="store_false")
    sp.add_argument("--no-enrich", dest="enrich", action="store_false")
    sp.set_defaults(fn=cmd_ingest)

    sp = sub.add_parser("enrich", help="enrich CVEs with CISA KEV & EPSS")
    sp.add_argument("--online", action="store_true", help="sync live CISA KEV and FIRST.org EPSS feeds")
    sp.set_defaults(fn=cmd_enrich)

    sub.add_parser("correlate", help="run attack-path correlation rules").set_defaults(fn=cmd_correlate)
    sp = sub.add_parser("overview"); budget(sp); sp.set_defaults(fn=cmd_overview)
    sp = sub.add_parser("search"); sp.add_argument("text", nargs="*"); sp.add_argument("--host")
    sp.add_argument("--cve"); sp.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"])
    budget(sp); sp.set_defaults(fn=cmd_search)
    sp = sub.add_parser("host"); sp.add_argument("host"); budget(sp); sp.set_defaults(fn=cmd_host)
    sp = sub.add_parser("show"); sp.add_argument("id"); sp.set_defaults(fn=cmd_show)
    sub.add_parser("firewall", help="Prompt-Injection Firewall report").set_defaults(fn=cmd_firewall)

    sp = sub.add_parser("policy", help="lookup or ingest compliance/policy clauses")
    sp.add_argument("query", nargs="*")
    sp.add_argument("--framework", help="filter or label framework (e.g. NIST, OWASP, PCI, CBN, NDPA)")
    sp.add_argument("--ingest", help="ingest a Markdown/text internal policy document")
    budget(sp, 800)
    sp.set_defaults(fn=cmd_policy)

    sp = sub.add_parser("ask"); sp.add_argument("question"); budget(sp)
    sp.add_argument("-m", "--model", default="llama3.1"); sp.add_argument("--show-context", action="store_true")
    sp.set_defaults(fn=cmd_ask)
    sub.add_parser("savings").set_defaults(fn=cmd_savings)
    sub.add_parser("stats").set_defaults(fn=cmd_stats)
    sub.add_parser("workspaces", help="list isolated workspaces").set_defaults(fn=cmd_workspaces)

    sp = sub.add_parser("demo", help="seed a realistic multi-scanner demo workspace")
    sp.add_argument("--demo-workspace", default="acme-fintech")
    sp.set_defaults(fn=cmd_demo)

    sp = sub.add_parser("serve", help="start HTTP API + Web Command Center")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8787)
    sp.add_argument("--api-key", default=None, help="optional Bearer API key")
    sp.set_defaults(fn=cmd_serve)

    sub.add_parser("self-check", help="run adversarial self-red-team & benign FP regression check").set_defaults(fn=cmd_self_check)
    sub.add_parser("evolve", help="run self-check and synthesize signed declarative Immune Rule Packs").set_defaults(fn=cmd_evolve)
    sub.add_parser("verify-ledger", help="cryptographically verify SHA-256 AI Flight Recorder integrity").set_defaults(fn=cmd_verify_ledger)

    sp = sub.add_parser("ci-report", help="generate Markdown PR security summary and evaluate CI gates")
    sp.add_argument("files", nargs="+", help="scan files or directories")
    budget(sp, 900)
    sp.add_argument("--output", default=None, help="optional path to write Markdown report")
    sp.add_argument("--no-fail-on-kev", dest="fail_on_kev", action="store_false")
    sp.add_argument("--no-fail-on-injection", dest="fail_on_injection", action="store_false")
    sp.add_argument("--fail-on-severity", choices=["critical", "high", "medium", "low"], default=None)
    sp.set_defaults(fn=cmd_ci_report)

    sp = sub.add_parser("proxy", help="run inline MCP Firewall Proxy with ABOM rug-pull blocker")
    sp.add_argument("--server-id", default=None, help="name for upstream MCP server in ABOM lockfile")
    sp.add_argument("--strict-abom", action="store_true", help="block any unpinned tool instead of auto-pinning")
    sp.add_argument("upstream", nargs=argparse.REMAINDER, help="upstream MCP server command after --")
    sp.set_defaults(fn=cmd_proxy)

    sub.add_parser("mcp", help="run the read-only MCP server on stdio").set_defaults(fn=cmd_mcp)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
