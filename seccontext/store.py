"""Local SQLite store with multi-workspace isolation, FTS5 search, policies, and audit log."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import SEVERITY_RANK, Item

DEFAULT_DB = Path(os.environ.get("SECCONTEXT_DB", Path.home() / ".seccontext" / "seccontext.db"))
DEFAULT_WORKSPACE = "default"
_MAX_PROVENANCE = 5  # sightings kept per item; the count keeps going


SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    key         TEXT PRIMARY KEY,
    workspace   TEXT NOT NULL DEFAULT 'default',
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    sev_rank    INTEGER NOT NULL,
    source      TEXT,
    host        TEXT,
    port        INTEGER,
    cve         TEXT,
    cvss        REAL,
    description TEXT,
    location    TEXT,
    data        TEXT DEFAULT '{}',
    provenance  TEXT DEFAULT '[]',
    flags       TEXT DEFAULT '[]',
    first_seen  TEXT,
    last_seen   TEXT,
    occurrences INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_items_rank ON items(sev_rank, cvss DESC);
CREATE INDEX IF NOT EXISTS idx_items_host ON items(host);
CREATE INDEX IF NOT EXISTS idx_items_cve  ON items(cve);
CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
    key UNINDEXED, title, description, host, cve, source, location
);
CREATE TABLE IF NOT EXISTS sources (
    path        TEXT PRIMARY KEY,
    workspace   TEXT NOT NULL DEFAULT 'default',
    fmt         TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    raw_bytes   INTEGER NOT NULL,
    raw_tokens  INTEGER NOT NULL,
    items       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    ref         TEXT PRIMARY KEY,
    framework   TEXT NOT NULL,
    title       TEXT NOT NULL,
    text        TEXT NOT NULL,
    source      TEXT NOT NULL DEFAULT 'builtin'
);
CREATE VIRTUAL TABLE IF NOT EXISTS policies_fts USING fts5(
    ref UNINDEXED, framework, title, text
);
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    workspace   TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    query       TEXT,
    tokens      INTEGER DEFAULT 0,
    blocked     INTEGER DEFAULT 0,
    detail      TEXT
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path | str = DEFAULT_DB, *, workspace: str = DEFAULT_WORKSPACE):
        self.path = Path(path)
        self.workspace = workspace or DEFAULT_WORKSPACE
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if str(path) != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(SCHEMA)
        self._migrate()
        self._seed_builtin_policies()
        if str(path) != ":memory:":
            try:
                os.chmod(self.path, 0o600)  # findings are sensitive
            except OSError:
                pass

    def _migrate(self) -> None:
        """Upgrade v0.1 databases seamlessly in place."""
        for tbl in ("items", "sources"):
            cols = {r["name"] for r in self.db.execute(f"PRAGMA table_info({tbl})")}
            if "workspace" not in cols:
                self.db.execute(f"ALTER TABLE {tbl} ADD COLUMN workspace TEXT NOT NULL DEFAULT 'default'")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_items_ws ON items(workspace, sev_rank)")
        self.db.commit()

    def _seed_builtin_policies(self) -> None:
        count = self.db.execute("SELECT COUNT(*) FROM policies").fetchone()[0]
        if count == 0:
            from .policies import BUILTIN_POLICIES
            self.upsert_policies(BUILTIN_POLICIES, source="builtin")

    # ── writes ──────────────────────────────────────────────────────────
    def upsert(self, item: Item) -> bool:
        """Insert, or record another sighting. Returns True if the item is new."""
        ws = item.workspace or self.workspace
        item.workspace = ws
        key = item.key()
        seen = item.seen_at or _now()
        row = self.db.execute("SELECT provenance, flags, sev_rank FROM items WHERE key = ?", (key,)).fetchone()
        if row:
            prov = json.loads(row["provenance"])
            if item.provenance and item.provenance not in prov:
                prov = (prov + [item.provenance])[-_MAX_PROVENANCE:]
            flags = sorted(set(json.loads(row["flags"])) | set(item.flags))
            rank = min(row["sev_rank"], SEVERITY_RANK[item.severity])
            self.db.execute(
                """UPDATE items SET occurrences = occurrences + 1, last_seen = MAX(last_seen, ?),
                   provenance = ?, flags = ?, sev_rank = ?, severity = ?,
                   cvss = COALESCE(MAX(cvss, ?), cvss, ?) WHERE key = ?""",
                (seen, json.dumps(prov), json.dumps(flags), rank, _sev_name(rank), item.cvss, item.cvss, key),
            )
            return False

        self.db.execute(
            """INSERT INTO items (key, workspace, kind, title, severity, sev_rank, source, host, port, cve, cvss,
                                  description, location, data, provenance, flags, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (key, ws, item.kind, item.title, item.severity, SEVERITY_RANK[item.severity], item.source, item.host,
             item.port, item.cve, item.cvss, item.description, item.location, json.dumps(item.data, default=str),
             json.dumps([item.provenance] if item.provenance else []), json.dumps(sorted(set(item.flags))),
             seen, seen),
        )
        self.db.execute(
            "INSERT INTO items_fts (key, title, description, host, cve, source, location) VALUES (?,?,?,?,?,?,?)",
            (key, item.title, item.description, item.host or "", item.cve or "", item.source, item.location or ""),
        )
        return True

    def add_many(self, items: Iterable[Item]) -> tuple[int, int]:
        new = seen = 0
        for it in items:
            if self.upsert(it):
                new += 1
            else:
                seen += 1
        self.db.commit()
        return new, seen

    def update_enrichment(self, key: str, flags: list[str], data: dict[str, Any]) -> None:
        self.db.execute(
            "UPDATE items SET flags = ?, data = ? WHERE key = ?",
            (json.dumps(sorted(set(flags))), json.dumps(data, default=str), key),
        )

    def record_source(
        self,
        path: str,
        fmt: str,
        raw_bytes: int,
        raw_tokens: int,
        items: int,
        *,
        workspace: str | None = None,
    ) -> None:
        ws = workspace or self.workspace
        store_key = f"{ws}::{path}" if ws != DEFAULT_WORKSPACE else path
        self.db.execute(
            "INSERT OR REPLACE INTO sources (path, workspace, fmt, ingested_at, raw_bytes, raw_tokens, items) "
            "VALUES (?,?,?,?,?,?,?)",
            (store_key, ws, fmt, _now(), raw_bytes, raw_tokens, items),
        )
        self.db.commit()

    def clear_kind(self, kind: str, *, workspace: str | None = None) -> None:
        ws = workspace or self.workspace
        keys = [r[0] for r in self.db.execute("SELECT key FROM items WHERE kind = ? AND workspace = ?", (kind, ws))]
        self.db.executemany("DELETE FROM items_fts WHERE key = ?", [(k,) for k in keys])
        self.db.execute("DELETE FROM items WHERE kind = ? AND workspace = ?", (kind, ws))
        self.db.commit()

    def upsert_policies(self, clauses: Iterable[dict[str, str]], *, source: str = "custom") -> int:
        n = 0
        for c in clauses:
            ref = c["ref"]
            self.db.execute("DELETE FROM policies_fts WHERE ref = ?", (ref,))
            self.db.execute(
                "INSERT OR REPLACE INTO policies (ref, framework, title, text, source) VALUES (?,?,?,?,?)",
                (ref, c["framework"], c["title"], c["text"], source),
            )
            self.db.execute(
                "INSERT INTO policies_fts (ref, framework, title, text) VALUES (?,?,?,?)",
                (ref, c["framework"], c["title"], c["text"]),
            )
            n += 1
        self.db.commit()
        return n

    def record_audit(
        self,
        action: str,
        *,
        actor: str = "cli",
        query: str | None = None,
        tokens: int = 0,
        blocked: int = 0,
        detail: str | None = None,
        workspace: str | None = None,
    ) -> None:
        self.db.execute(
            "INSERT INTO audit_log (ts, workspace, actor, action, query, tokens, blocked, detail) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (_now(), workspace or self.workspace, actor, action, query, tokens, blocked, detail),
        )
        self.db.commit()

    # ── reads ───────────────────────────────────────────────────────────
    def query(
        self,
        text: str | None = None,
        *,
        kind: str | None = None,
        min_severity: str | None = None,
        host: str | None = None,
        cve: str | None = None,
        any_word: bool = False,
        workspace: str | None = None,
        include_quarantined: bool = True,
        only_flagged: bool = False,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Items matching the filters, worst first (KEV boosted, doubtful CVEs last)."""
        ws = workspace or self.workspace
        where, args = ["i.workspace = ?"], [ws]
        sql = "SELECT i.* FROM items i"
        if text:
            sql += " JOIN items_fts f ON f.key = i.key"
            where.append("items_fts MATCH ?")
            args.append(_fts_query(text, any_word))
        if kind:
            where.append("i.kind = ?"); args.append(kind)
        if min_severity:
            where.append("i.sev_rank <= ?"); args.append(SEVERITY_RANK[min_severity])
        if host:
            where.append("i.host = ?"); args.append(host)
        if cve:
            where.append("i.cve = ?"); args.append(cve.upper())
        if not include_quarantined:
            where.append("i.flags NOT LIKE '%possible-injection%'")
        if only_flagged:
            where.append("i.flags LIKE '%possible-injection%'")

        sql += " WHERE " + " AND ".join(where)
        # Doubtful CVE matches sort after everything else; CISA KEV rises to the top.
        sql += (
            " ORDER BY (i.flags LIKE '%likely-%') ASC,"
            " (i.flags LIKE '%cisa-kev%') DESC,"
            " i.sev_rank ASC, COALESCE(i.cvss, 0) DESC,"
            " i.occurrences DESC, i.last_seen DESC LIMIT ?"
        )
        args.append(limit)
        return [_row(r) for r in self.db.execute(sql, args)]

    def get(self, key: str) -> dict[str, Any] | None:
        r = self.db.execute("SELECT * FROM items WHERE key = ?", (key,)).fetchone()
        return _row(r) if r else None

    def search_policies(
        self,
        query: str | None = None,
        *,
        framework: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        where, args = [], []
        sql = "SELECT p.* FROM policies p"
        if query:
            sql += " JOIN policies_fts f ON f.ref = p.ref"
            where.append("policies_fts MATCH ?")
            args.append(_fts_query(query, any_word=True))
        if framework:
            where.append("LOWER(p.framework) LIKE ?")
            args.append(f"%{framework.lower()}%")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY p.framework, p.ref LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self.db.execute(sql, args)]

    def list_workspaces(self) -> list[dict[str, Any]]:
        rows = self.db.execute(
            """SELECT workspace,
                      SUM(CASE WHEN kind='finding' THEN 1 ELSE 0 END) AS findings,
                      SUM(CASE WHEN kind='correlation' THEN 1 ELSE 0 END) AS correlations,
                      SUM(CASE WHEN flags LIKE '%possible-injection%' THEN 1 ELSE 0 END) AS flagged,
                      SUM(CASE WHEN flags LIKE '%cisa-kev%' THEN 1 ELSE 0 END) AS kev
               FROM items GROUP BY workspace ORDER BY workspace"""
        ).fetchall()
        out = [dict(r) for r in rows]
        if not any(r["workspace"] == self.workspace for r in out):
            out.insert(0, {"workspace": self.workspace, "findings": 0, "correlations": 0, "flagged": 0, "kev": 0})
        return out

    def recent_audit(self, *, workspace: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        if workspace:
            rows = self.db.execute(
                "SELECT * FROM audit_log WHERE workspace = ? ORDER BY id DESC LIMIT ?", (workspace, limit)
            ).fetchall()
        else:
            rows = self.db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self, *, workspace: str | None = None) -> dict[str, Any]:
        ws = workspace or self.workspace
        by_sev = {r["severity"]: r["n"] for r in self.db.execute(
            "SELECT severity, COUNT(*) n FROM items WHERE kind='finding' AND workspace = ? GROUP BY severity", (ws,))}
        sources = [dict(r) for r in self.db.execute(
            "SELECT * FROM sources WHERE workspace = ? ORDER BY ingested_at DESC", (ws,))]
        return {
            "workspace": ws,
            "findings": sum(by_sev.values()),
            "by_severity": by_sev,
            "correlations": self.db.execute(
                "SELECT COUNT(*) FROM items WHERE kind='correlation' AND workspace = ?", (ws,)).fetchone()[0],
            "hosts": self.db.execute(
                "SELECT COUNT(DISTINCT host) FROM items WHERE host IS NOT NULL AND workspace = ?", (ws,)).fetchone()[0],
            "flagged": self.db.execute(
                "SELECT COUNT(*) FROM items WHERE flags LIKE '%possible-injection%' AND workspace = ?", (ws,)).fetchone()[0],
            "doubtful": self.db.execute(
                "SELECT COUNT(*) FROM items WHERE flags LIKE '%likely-%' AND workspace = ?", (ws,)).fetchone()[0],
            "kev": self.db.execute(
                "SELECT COUNT(*) FROM items WHERE flags LIKE '%cisa-kev%' AND workspace = ?", (ws,)).fetchone()[0],
            "policies": self.db.execute("SELECT COUNT(*) FROM policies").fetchone()[0],
            "raw_tokens": sum(s["raw_tokens"] for s in sources),
            "sources": sources,
        }


def _sev_name(rank: int) -> str:
    from .models import SEVERITIES
    return SEVERITIES[rank]


def _row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    for k in ("data", "provenance", "flags"):
        d[k] = json.loads(d[k]) if d.get(k) else ([] if k != "data" else {})
    return d


def _fts_query(text: str, any_word: bool = False) -> str:
    """Treat user text as plain words, not FTS syntax (no injection into MATCH)."""
    words = [w for w in "".join(c if c.isalnum() or c in "-._" else " " for c in text).split() if w]
    return (" OR " if any_word else " ").join('"' + w.replace('"', "") + '"' for w in words) or '""'
