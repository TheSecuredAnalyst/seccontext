"""seccontext — budgeted security context for AI.

  seccontext ingest FILE...          read SecSuite JSON/DB or SARIF into the local store
  seccontext correlate               run SecSuite's correlation rules over everything
  seccontext overview [-b N]         what an AI would see first
  seccontext search TEXT [...]       full-text search, worst first
  seccontext host HOST               everything on one host
  seccontext show ID                 one item in full, with provenance
  seccontext ask "QUESTION"          answer with a local Ollama model
  seccontext savings                 tokens saved vs. feeding raw scanner output
  seccontext stats                   what is in the store
  seccontext mcp                     run the MCP server (stdio)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import correlate as correlation
from . import ingest, llm
from .packer import tokens
from .service import DEFAULT_BUDGET, Context, question_context
from .store import DEFAULT_DB, Store


def _store(args) -> Store:
    return Store(args.db)


def cmd_ingest(args) -> int:
    store = _store(args)
    for p in args.files:
        path = Path(p)
        try:
            fmt, items = ingest.read(path)
        except (ValueError, OSError) as e:
            print(f"skip  {path}: {e}", file=sys.stderr)
            continue
        new, seen = store.add_many(items)
        # What a model would read if handed this source directly. For a database
        # that is its records as JSON, not the file (pages, indexes, free space).
        raw = path.stat().st_size if fmt != "secsuite-db" else len(ingest.raw_records_json(path))
        store.record_source(str(path.resolve()), fmt, raw, (raw + 3) // 4, len(items))
        flagged = sum("possible-injection" in i.flags for i in items)
        print(f"{fmt:13} {path.name}: {len(items)} findings ({new} new, {seen} repeat sightings)"
              + (f", {flagged} flagged as possible AI injection" if flagged else ""))
    if args.correlate and correlation.available():
        print(f"correlations: {correlation.run(store)}")
    return 0


def cmd_correlate(args) -> int:
    if not correlation.available():
        print("SecSuite is not installed in this environment; correlation is unavailable.", file=sys.stderr)
        return 1
    print(f"{correlation.run(_store(args))} correlations")
    return 0


def _print(result: dict) -> int:
    print(result["text"])
    print(f"\n— {result['tokens']} tokens", file=sys.stderr)
    return 0


def cmd_overview(args) -> int:
    return _print(Context(_store(args)).overview(args.budget))


def cmd_search(args) -> int:
    return _print(Context(_store(args)).search(" ".join(args.text) or None, host=args.host, cve=args.cve,
                                                 min_severity=args.min_severity, budget=args.budget))


def cmd_host(args) -> int:
    return _print(Context(_store(args)).host(args.host, args.budget))


def cmd_show(args) -> int:
    r = Context(_store(args)).get(args.id)
    if not r:
        print(f"no unique item with id {args.id}", file=sys.stderr)
        return 1
    return _print(r)


def cmd_ask(args) -> int:
    ctx = question_context(Context(_store(args)), args.question, args.budget)
    if args.show_context:
        print(ctx["text"], "\n", file=sys.stderr)
    print(f"[context: {ctx['tokens']} tokens, {ctx['shown']}/{ctx['total']} items; model: {args.model}]\n",
          file=sys.stderr)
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
    s = Context(_store(args)).savings()
    if not s["raw_tokens"]:
        print("Nothing ingested yet.")
        return 0
    print(f"Raw scanner output ({s['sources']} file(s)): ~{s['raw_tokens']:,} tokens")
    print(f"SecContext overview:                ~{s['overview_tokens']:,} tokens")
    print(f"That is {s['ratio']}× less for the model to read.")
    return 0


def cmd_stats(args) -> int:
    s = _store(args).stats()
    print(f"findings {s['findings']}  correlations {s['correlations']}  hosts {s['hosts']}  "
          f"flagged {s['flagged']}")
    print("by severity: " + ", ".join(f"{k} {v}" for k, v in sorted(s["by_severity"].items())))
    for src in s["sources"]:
        print(f"  {src['fmt']:13} {src['items']:5} items  {src['path']}")
    return 0


def cmd_mcp(args) -> int:
    from . import mcp_server
    import os
    os.environ["SECCONTEXT_DB"] = str(args.db)
    mcp_server.main()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="seccontext", description="Budgeted security context for AI.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help=f"store location (default {DEFAULT_DB})")
    sub = p.add_subparsers(dest="cmd", required=True)

    def budget(sp):
        sp.add_argument("-b", "--budget", type=int, default=DEFAULT_BUDGET, help="token budget")

    sp = sub.add_parser("ingest", help="read scanner output"); sp.add_argument("files", nargs="+")
    sp.add_argument("--no-correlate", dest="correlate", action="store_false"); sp.set_defaults(fn=cmd_ingest)
    sub.add_parser("correlate", help="run correlation rules").set_defaults(fn=cmd_correlate)
    sp = sub.add_parser("overview"); budget(sp); sp.set_defaults(fn=cmd_overview)
    sp = sub.add_parser("search"); sp.add_argument("text", nargs="*"); sp.add_argument("--host")
    sp.add_argument("--cve"); sp.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"])
    budget(sp); sp.set_defaults(fn=cmd_search)
    sp = sub.add_parser("host"); sp.add_argument("host"); budget(sp); sp.set_defaults(fn=cmd_host)
    sp = sub.add_parser("show"); sp.add_argument("id"); sp.set_defaults(fn=cmd_show)
    sp = sub.add_parser("ask"); sp.add_argument("question"); budget(sp)
    sp.add_argument("-m", "--model", default="llama3.1"); sp.add_argument("--show-context", action="store_true")
    sp.set_defaults(fn=cmd_ask)
    sub.add_parser("savings").set_defaults(fn=cmd_savings)
    sub.add_parser("stats").set_defaults(fn=cmd_stats)
    sub.add_parser("mcp", help="run the MCP server on stdio").set_defaults(fn=cmd_mcp)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
