from test_graph import FULL, add_scan

from health import impact, service_health
from scenario import replay

PATH = ["meta:21", "app:8080", "db:8080"]


def play(con, scan):
    con.commit = lambda: None  # keep the test inside its rollback
    number = replay(con, PATH, scan)
    result = con.execute("SELECT result FROM scenarios WHERE id = %s", (number,)).fetchone()[0]
    events = con.execute("""SELECT step, kind, detail FROM scenario_events
                            WHERE scenario_id = %s ORDER BY id""", (number,)).fetchall()
    return result, events


def test_open_path_reaches_the_target(con):
    result, events = play(con, add_scan(con, FULL))
    assert result == "target reached"
    assert [e[1] for e in events] == ["observed", "simulated"] * 3 + ["simulated"]


def test_fixed_path_is_stopped(con):
    result, events = play(con, add_scan(con, [f for f in FULL if f[0] != "app"]))
    assert result == "stopped at meta"
    assert events[-1][0] == 2


def test_missing_connection_stops_the_attacker(con):
    result, _ = play(con, add_scan(con, FULL, (("attacker", "meta"), ("app", "db"))))
    assert result == "stopped at meta"


def test_health_separates_fixed_and_lost_services(con):
    before = add_scan(con, FULL)
    after = add_scan(con, [f for f in FULL if f[:2] == ("db", 8080) or f[1] == 21])
    con.execute("INSERT INTO fixes (scan_id, finding, result) VALUES (%s, 'app:8080', 'verified')",
                (before,))
    assert service_health(con, before, after) == {
        "closed by a fix": ["app:8080"], "still working": ["db:8080", "meta:21"],
        "lost": ["meta:139"]}


def test_impact_names_the_service(con):
    assert impact(con, add_scan(con, FULL), "app:8080") == (
        "Stops x on port 8080. No other open service runs on app.")
