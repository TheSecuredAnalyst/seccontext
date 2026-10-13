"""Local SQLite store with full-text search. Nothing leaves the machine."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import SEVERITY_RANK, Item

DEFAULT_DB = Path(os.environ.get("SECCONTEXT_DB", Path.home() / ".seccontext" / "seccontext.db"))
_MAX_PROVENANCE = 5  # sightings kept per item; the count keeps going


SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    key         TEXT PRIMARY KEY,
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
    fmt         TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    raw_bytes   INTEGER NOT NULL,
    raw_tokens  INTEGER NOT NULL,
    items       INTEGER NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path | str = DEFAULT_DB):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        if str(path) != ":memory:":
            try:
                os.chmod(self.path, 0o600)  # findings are sensitive
            except OSError:
                pass

    # ── writes ──────────────────────────────────────────────────────────
    def upsert(self, item: Item) -> bool:
        """Insert, or record another sighting. Returns True if the item is new."""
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
            """INSERT INTO items (key, kind, title, severity, sev_rank, source, host, port, cve, cvss,
                                  description, location, data, provenance, flags, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (key, item.kind, item.title, item.severity, SEVERITY_RANK[item.severity], item.source, item.host,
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

    def record_source(self, path: str, fmt: str, raw_bytes: int, raw_tokens: int, items: int) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO sources (path, fmt, ingested_at, raw_bytes, raw_tokens, items) VALUES (?,?,?,?,?,?)",
            (path, fmt, _now(), raw_bytes, raw_tokens, items),
        )
        self.db.commit()

    def clear_kind(self, kind: str) -> None:
        keys = [r[0] for r in self.db.execute("SELECT key FROM items WHERE kind = ?", (kind,))]
        self.db.executemany("DELETE FROM items_fts WHERE key = ?", [(k,) for k in keys])
        self.db.execute("DELETE FROM items WHERE kind = ?", (kind,))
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
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Items matching the filters, worst first."""
        where, args = [], []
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
        if where:
            sql += " WHERE " + " AND ".join(where)
        # Doubtful CVE matches sort after everything else, so a likely-false
        # "critical" cannot crowd a real "high" out of the budget.
        sql += (" ORDER BY (i.flags LIKE '%likely-%') ASC, i.sev_rank ASC, COALESCE(i.cvss, 0) DESC,"
                " i.occurrences DESC, i.last_seen DESC LIMIT ?")
        args.append(limit)
        return [_row(r) for r in self.db.execute(sql, args)]

    def get(self, key: str) -> dict[str, Any] | None:
        r = self.db.execute("SELECT * FROM items WHERE key = ?", (key,)).fetchone()
        return _row(r) if r else None

    def stats(self) -> dict[str, Any]:
        by_sev = {r["severity"]: r["n"] for r in self.db.execute(
            "SELECT severity, COUNT(*) n FROM items WHERE kind='finding' GROUP BY severity")}
        sources = [dict(r) for r in self.db.execute("SELECT * FROM sources ORDER BY ingested_at DESC")]
        return {
            "findings": sum(by_sev.values()),
            "by_severity": by_sev,
            "correlations": self.db.execute("SELECT COUNT(*) FROM items WHERE kind='correlation'").fetchone()[0],
            "hosts": self.db.execute("SELECT COUNT(DISTINCT host) FROM items WHERE host IS NOT NULL").fetchone()[0],
            "flagged": self.db.execute("SELECT COUNT(*) FROM items WHERE flags LIKE '%possible-injection%'").fetchone()[0],
            "doubtful": self.db.execute("SELECT COUNT(*) FROM items WHERE flags LIKE '%likely-%'").fetchone()[0],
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
