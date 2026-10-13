"""CVE match doubts, checked against real NVD descriptions that a keyword-based
lookup attached to services on a real host (SecSuite `vuln scan`, 13 Oct 2026)."""

import pytest

from seccontext.ingest import cve_match_doubts

CASES = [
    # (product, version, description opening, expected flags)
    ("nginx", "1.28.3", "Authelia is a a single sign-on multi-factor portal for web apps. This affects uses who "
     "are using nginx ngx_http_auth_request_module with Authelia", ["likely-mismatch"]),
    ("nginx", "1.28.3", "zzcms version 8.3 and earlier contains a SQL Injection vulnerability in zt/top.php",
     ["likely-mismatch"]),
    ("nginx", "1.28.3", "Use-after-free vulnerability in the resolver in nginx 0.6.18 through 1.8.0 and 1.9.x "
     "before 1.9.10 allows remote attackers to cause a denial of service", ["likely-not-affected"]),
    ("nginx", "1.28.3", "NGINX Unit before 1.7.1 might allow an attacker to cause a heap-based buffer overflow",
     ["likely-not-affected"]),
    ("MySQL", "8.4.11-0ubuntu0.26.04.1", "Oracle MySQL through 5.5.52, 5.6.x through 5.6.33, and 5.7.x through "
     "5.7.15; MariaDB before 5.5.51, 10.0.x before 10.0.27, and 10.1.x before 10.1.17; and Percona Server before "
     "5.5.51-38.1 allow local users to create arbitrary configurations", ["likely-not-affected"]),
    ("MySQL", "8.4.11", "Vulnerability in the MySQL Shell product of Oracle MySQL (component: Shell for VS Code).",
     ["likely-mismatch"]),
    ("nginx", "1.28.3", "Previously, Puppet Discovery was shipped with a default generated TLS certificate in the "
     "nginx container.", ["likely-mismatch"]),
    # Real issues for the product: must NOT be doubted.
    ("MySQL", "8.4.11", "Vulnerability in the MySQL Server product of Oracle MySQL (component: Server: Optimizer).", []),
    ("CUPS", "2.4", "OpenPrinting CUPS is a standards-based, open source printing system for Linux and other "
     "Unix-like operating systems. Starting in version 2.0.0 and prior to version 2.4.6, CUPS logs data", []),
    ("CUPS", "2.4", "Due to failure in validating the length provided by an attacker-crafted PPD PostScript "
     "document, CUPS and libppd are susceptible to a heap-based buffer overflow", []),
    ("nginx", "1.28.3", "A security issue in nginx resolver before 1.29.1 may allow ...", []),
]


@pytest.mark.parametrize("product,version,text,expected", CASES)
def test_cve_match_doubts(product, version, text, expected):
    assert cve_match_doubts(text, product, "", version) == expected


def test_imprecise_version_is_never_judged_not_affected():
    assert "likely-not-affected" not in cve_match_doubts("CUPS before 2.4.6 leaks memory", "CUPS", "", "2.4")


def test_doubtful_matches_sort_after_real_ones():
    from seccontext.models import Item
    from seccontext.store import Store
    s = Store(":memory:")
    s.add_many([Item(kind="finding", title="doubtful critical", host="h", severity="critical", flags=["likely-mismatch"]),
                Item(kind="finding", title="real high", host="h", severity="high")])
    assert [r["title"] for r in s.query()] == ["real high", "doubtful critical"]


def test_correlation_ignores_doubtful_cve_matches():
    pytest.importorskip("modules.correlation")
    from seccontext import correlate
    from seccontext.models import Item
    from seccontext.store import Store
    s = Store(":memory:")
    svc = Item(kind="finding", title="Open tcp/80: nginx 1.28.3", host="10.0.0.9", port=80, source="osint.port_scan",
               data={"service": "http", "product": "nginx", "version": "1.28.3"})
    doubtful = Item(kind="finding", title="CVE-2021-32637 — nginx 1.28.3", host="10.0.0.9", port=80,
                    source="vulnscan.cve_lookup", severity="critical", cve="CVE-2021-32637", cvss=10.0,
                    flags=["likely-mismatch"])
    s.add_many([svc, doubtful])
    assert correlate.run(s) == 0
    s.add_many([Item(kind="finding", title="CVE-2099-0001 — nginx 1.28.3", host="10.0.0.9", port=80,
                     source="vulnscan.cve_lookup", severity="critical", cve="CVE-2099-0001", cvss=9.8)])
    assert correlate.run(s) >= 1


# Real matches from the 172.22.200.152 production scan (13 Oct 2026).
SERVER_CASES = [
    # Pulpcore bug, Gunicorn is only the deployment environment.
    ("Gunicorn", "", "An authentication bypass vulnerability has been identified in Pulpcore when deployed "
     "with Gunicorn versions prior to 22.0, due to the puppet-pulpcore configuration", ["likely-mismatch"]),
    # OpenSSH 9.6p1 includes the "before 9.6" fixes.
    ("OpenSSH", "9.6p1 Ubuntu 3ubuntu13.19", "In ssh in OpenSSH before 9.6, OS command injection might occur "
     "if a user name or host name has shell metacharacters", ["likely-not-affected"]),
    ("OpenSSH", "9.6p1 Ubuntu 3ubuntu13.19", "The SSH transport protocol with certain OpenSSH extensions, found "
     "in OpenSSH before 9.6 and other products, allows remote attackers to bypass integrity checks", ["likely-not-affected"]),
    ("OpenSSH", "9.6p1 Ubuntu 3ubuntu13.19", "In ssh-agent in OpenSSH before 9.6, certain destination constraints "
     "can be incompletely applied", ["likely-not-affected"]),
]


@pytest.mark.parametrize("product,version,text,expected", SERVER_CASES)
def test_server_scan_cases(product, version, text, expected):
    assert cve_match_doubts(text, product, "", version) == expected


def test_openssh_patch_version_is_precise():
    from seccontext.ingest import _vtuple, _precise
    assert _precise("9.6p1")
    assert _vtuple("9.6p1") > _vtuple("9.6")
    assert _vtuple("9.6p1") < _vtuple("9.7")
