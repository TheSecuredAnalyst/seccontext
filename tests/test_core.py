import json
import sqlite3

import pytest

from seccontext import ingest, packer
from seccontext.models import Item, norm_severity, severity_from_cvss
from seccontext.sanitize import clean
from seccontext.service import Context
from seccontext.store import Store


@pytest.fixture
def store():
    return Store(":memory:")


def audit_file(tmp_path, findings):
    p = tmp_path / "audit.json"
    p.write_text(json.dumps({"audit_date": "2026-10-13T08:00:00+01:00", "hostname": "lab-host",
                             "os": "Ubuntu 24.04", "kernel": "6.8", "summary": {}, "findings": findings}))
    return p


# ── de-duplication ─────────────────────────────────────────────────────────
def test_different_ports_are_different_findings(store):
    a = Item(kind="finding", title="Port 8000/tcp exposed", host="lab-host", port=8000)
    b = Item(kind="finding", title="Port 8001/tcp exposed", host="lab-host", port=8001)
    assert store.add_many([a, b]) == (2, 0)


def test_same_issue_seen_twice_is_one_item_with_two_sightings(store):
    a = Item(kind="finding", title="Firewall inactive", host="lab-host", severity="high")
    store.add_many([a])
    store.add_many([Item(kind="finding", title="Firewall  inactive", host="lab-host", severity="high")])
    rows = store.query()
    assert len(rows) == 1 and rows[0]["occurrences"] == 2


def test_repeat_sighting_keeps_the_worse_severity(store):
    store.add_many([Item(kind="finding", title="Old TLS", host="h", severity="low")])
    store.add_many([Item(kind="finding", title="Old TLS", host="h", severity="high")])
    assert store.query()[0]["severity"] == "high"


# ── severity mapping ───────────────────────────────────────────────────────
@pytest.mark.parametrize("raw,expected", [("CRITICAL", "critical"), ("warning", "medium"), ("note", "low"),
                                          ("", "info"), ("bogus", "info")])
def test_norm_severity(raw, expected):
    assert norm_severity(raw) == expected


def test_severity_from_cvss():
    assert [severity_from_cvss(s) for s in (9.8, 7.5, 5.9, 2.0, 0, None)] == \
        ["critical", "high", "medium", "low", "info", "info"]


# ── sanitising ─────────────────────────────────────────────────────────────
def test_clean_strips_control_and_ansi_and_bounds_length():
    s = clean("\x1b[31mred\x1b[0m\x00 text‮\n  more" + "x" * 1000, max_len=50)
    assert "\x1b" not in s and "\x00" not in s and "‮" not in s and "\n" not in s
    assert s.startswith("red text more") and len(s) == 50


def test_untrusted_text_is_quoted_in_output(store):
    store.add_many([Item(kind="finding", title='Banner says "hello"', host="h", severity="high")])
    text = Context(store).overview(800)["text"]
    assert '"Banner says \\"hello\\""' in text
    assert "untrusted data" in text


# ── readers ────────────────────────────────────────────────────────────────
def test_audit_reader_extracts_ports_and_cves(tmp_path):
    p = audit_file(tmp_path, [
        {"severity": "MEDIUM", "section": "3. NETWORK", "message": "Port 8000/tcp: exposed to network", "detail": "Bind to localhost"},
        {"severity": "MEDIUM", "section": "2. CVE", "message": "CVE-2024-32002: git 2.43.0 — check", "detail": "Upgrade git"},
        {"severity": "HIGH", "section": "1. HARDENING", "message": "Firewall inactive", "detail": "Enable it"},
    ])
    fmt, items = ingest.read(p)
    assert fmt == "secsuite-audit"
    assert [i.port for i in items] == [8000, None, None]
    assert items[1].cve == "CVE-2024-32002"
    assert {i.host for i in items} == {"lab-host"}


def test_secsuite_db_is_read_only_and_parsed(tmp_path):
    db = tmp_path / "secsuite.db"
    c = sqlite3.connect(db)
    c.executescript("""
        CREATE TABLE runs (id TEXT PRIMARY KEY, engagement_id TEXT, operator TEXT, target TEXT, mode TEXT, started_at TEXT);
        CREATE TABLE findings (id INTEGER PRIMARY KEY, run_id TEXT, ip TEXT, port INTEGER, service TEXT, version TEXT,
            cve_id TEXT, cvss_score REAL, exploit_status TEXT, attack_tags TEXT, already_exploited INTEGER,
            hunt_evidence TEXT, created_at TEXT);
        CREATE TABLE entities (id TEXT); CREATE TABLE remediations (id INTEGER);
        INSERT INTO runs VALUES ('r1','eng-1','analyst','10.0.0.0/24','audit','2026-10-13');
        INSERT INTO findings VALUES (1,'r1','10.0.0.9',22,'ssh','OpenSSH 8.4','CVE-2020-14145',5.9,'NOT_CHECKED','[]',0,'[]','2026-10-13');
    """)
    c.commit(); c.close()
    before = db.read_bytes()
    fmt, items = ingest.read(db)
    assert fmt == "secsuite-db" and len(items) == 1
    it = items[0]
    assert (it.host, it.port, it.cve, it.severity) == ("10.0.0.9", 22, "CVE-2020-14145", "medium")
    assert it.provenance["engagement"] == "eng-1"
    assert db.read_bytes() == before


def test_sarif_reader(tmp_path):
    p = tmp_path / "scan.sarif"
    p.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "demo-scanner", "rules": [
            {"id": "R1", "shortDescription": {"text": "Weak TLS configuration"},
             "properties": {"security-severity": "7.5"}}]}},
        "results": [{"ruleId": "R1", "level": "warning", "message": {"text": "TLS 1.0 enabled"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "nginx.conf"},
                                                         "region": {"startLine": 12}}}]}]}]}))
    fmt, items = ingest.read(p)
    assert fmt == "sarif"
    assert (items[0].title, items[0].severity, items[0].location, items[0].source) == \
        ("Weak TLS configuration", "high", "nginx.conf:12", "demo-scanner")


def test_unknown_format_is_refused(tmp_path):
    p = tmp_path / "x.json"
    p.write_text('{"hello": 1}')
    with pytest.raises(ValueError):
        ingest.read(p)


# ── packing ────────────────────────────────────────────────────────────────
def test_budget_is_never_exceeded_and_cut_items_are_reported(store):
    store.add_many([Item(kind="finding", title=f"Issue number {n} with a longish title", host=f"h{n}",
                         severity=["critical", "high", "medium"][n % 3], description="detail " * 20)
                    for n in range(200)])
    for budget in (300, 800, 2000):
        r = Context(store).overview(budget)
        assert r["tokens"] <= budget
        assert r["shown"] < 200 and sum(r["omitted"].values()) > 0
        assert "more not shown" in r["text"]


def test_worst_first(store):
    store.add_many([Item(kind="finding", title="low one", host="h", severity="low"),
                    Item(kind="finding", title="critical one", host="h", severity="critical"),
                    Item(kind="finding", title="medium one", host="h", severity="medium")])
    assert [r["severity"] for r in store.query()] == ["critical", "medium", "low"]


# ── search ─────────────────────────────────────────────────────────────────
def test_search_text_cannot_inject_fts_syntax(store):
    store.add_many([Item(kind="finding", title="Redis without auth", host="h", severity="critical")])
    for q in ['redis" OR *', "NEAR(redis", "redis -- ; DROP", "(((", '"']:
        Context(store).search(q)  # must not raise
    assert Context(store).search("redis")["shown"] == 1


def test_search_falls_back_to_any_word(store):
    store.add_many([Item(kind="finding", title="Firewall inactive", host="h", severity="high")])
    assert Context(store).search("firewall nonsenseword")["shown"] == 1


def test_get_by_short_id_and_rejects_bad_ids(store):
    store.add_many([Item(kind="finding", title="Firewall inactive", host="h", severity="high")])
    key = store.query()[0]["key"]
    ctx = Context(store)
    assert "Firewall inactive" in ctx.get(key[:8])["text"]
    assert ctx.get("zz") is None and ctx.get("%") is None


# ── MCP surface ────────────────────────────────────────────────────────────
def test_every_mcp_tool_is_read_only():
    from seccontext import mcp_server
    assert mcp_server.READ_ONLY.read_only_hint is True
    assert mcp_server.READ_ONLY.destructive_hint is False


def test_generic_question_gets_the_overview_not_keyword_matches(store):
    from seccontext.service import question_context
    store.add_many([Item(kind="finding", title="Firewall inactive", host="h", severity="high", description="Enable it"),
                    Item(kind="finding", title="Kernel setting", host="h", severity="medium", description="Fix: sysctl")])
    text = question_context(Context(store), "What should I fix first on this laptop?", 800)["text"]
    assert text.index("Firewall inactive") < text.index("Kernel setting")
    assert "Relevant to the question" not in text
