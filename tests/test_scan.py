from scan import rate, read_cves, read_services

VULNERS = "\n  cpe:/a:x:\n\tCVE-2011-2523\t10.0\thttps://x\n\tEXPL-1\t9.9\thttps://x\t*EXPLOIT*\n"


def test_reads_only_cve_lines():
    assert read_cves(VULNERS) == {"CVE-2011-2523": 10.0}


def test_exact_version_has_high_confidence():
    assert rate("meta", 21, "ftp", "2.3.4", VULNERS) == (
        "CVE-2011-2523", 10.0, 1.0, 0.9, "CVE match")


def test_version_range_has_low_confidence():
    assert rate("meta", 139, "smb", "3.X - 4.X", VULNERS)[3] == 0.5


def test_service_without_cve_uses_our_rule():
    assert rate("meta", 23, "telnet", "", "")[-1] == "Our rule"


def test_unknown_service_is_not_rated():
    assert rate("meta", 6667, "irc", "", "") is None


def test_port_against_policy_is_a_finding():
    assert rate("app", 8080, "http-proxy", "", "")[1] == 5.0


def test_closed_ports_are_ignored():
    xml = """<nmaprun><host><ports>
      <port portid="21"><state state="open"/><service name="ftp" version="1"/></port>
      <port portid="22"><state state="closed"/></port></ports></host></nmaprun>"""
    assert [s[0] for s in read_services(xml)] == [21]
