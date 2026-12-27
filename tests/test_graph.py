from datetime import datetime, timezone

import pytest

from graph import find_paths

NOW = datetime.now(timezone.utc)


def add_scan(con, findings, reach=(("attacker", "meta"), ("meta", "app"), ("app", "db"))):
    scan = con.execute("""INSERT INTO scans (started_at, finished_at, tool)
                          VALUES (%s, %s, 'test') RETURNING id""", (NOW, NOW)).fetchone()[0]
    for src, dst in reach:
        con.execute("INSERT INTO reach VALUES (%s, %s, %s)", (scan, src, dst))
    for host, port, likelihood in findings:
        con.execute("INSERT INTO services VALUES (%s, %s, %s, 'ip', 'x', '')",
                    (scan, host, port))
        con.execute("""INSERT INTO findings VALUES
                       (%s, %s, %s, %s, 't', 'f', 5, 1, 1, %s, 'test')""",
                    (scan, f"{host}:{port}", host, port, likelihood))
    return scan


FULL = [("meta", 21, 0.9), ("meta", 139, 0.5), ("app", 8080, 0.27), ("db", 8080, 0.27)]


@pytest.fixture
def scan(con):
    return add_scan(con, FULL)


def test_paths_are_ranked(con, scan):
    assert find_paths(con, scan) == [
        (0.66, ["meta:21", "app:8080", "db:8080"]),
        (0.36, ["meta:139", "app:8080", "db:8080"])]


def test_choke_point_removes_every_path(con, scan):
    assert find_paths(con, scan, ignore="app:8080") == []


def test_fixing_one_entry_leaves_the_other(con, scan):
    assert len(find_paths(con, scan, ignore="meta:21")) == 1


def test_connection_without_finding_is_not_a_path(con):
    assert find_paths(con, add_scan(con, [f for f in FULL if f[0] != "app"])) == []


def test_finding_without_connection_is_not_a_path(con):
    reach = (("attacker", "meta"), ("app", "db"))
    assert find_paths(con, add_scan(con, FULL, reach)) == []


def test_scans_do_not_mix(con, scan):
    newer = add_scan(con, FULL[:2])
    assert find_paths(con, newer) == []
    assert len(find_paths(con, scan)) == 2


def test_empty_database_has_no_paths(con):
    assert find_paths(con, None) == []
