"""Replay one attack path on a saved scan. Nothing is attacked: moves are modeled."""
from graph import TARGET


def replay(con, path, scan_id):
    """Save a scenario and its events. Returns the scenario id.

    'observed' events come from the scan. 'simulated' events are our model.
    """
    scenario = con.execute(
        "INSERT INTO scenarios (scan_id, path, result) VALUES (%s, %s, 'running') RETURNING id",
        (scan_id, " -> ".join(path))).fetchone()[0]

    def event(step, host, finding, kind, detail):
        con.execute("""INSERT INTO scenario_events
                       (scenario_id, step, host, finding, kind, detail)
                       VALUES (%s, %s, %s, %s, %s, %s)""",
                    (scenario, step, host, finding, kind, detail))

    here, result = "attacker", "target reached"
    for step, finding in enumerate(path, 1):
        host = finding.split(":")[0]
        row = con.execute("SELECT title FROM findings WHERE scan_id = %s AND id = %s",
                          (scan_id, finding)).fetchone()
        linked = con.execute("""SELECT 1 FROM reach
                                WHERE scan_id = %s AND src = %s AND dst = %s""",
                             (scan_id, here, host)).fetchone()
        if not linked or not row:
            why = f"{finding} is not open in this scan" if linked else f"{here} cannot reach {host}"
            event(step, host, finding, "observed", why)
            event(step, host, finding, "simulated", f"Attacker is stopped at {here}")
            result = f"stopped at {here}"
            break
        event(step, host, finding, "observed", f"Open in scan {scan_id}: {row[0]}")
        event(step, host, finding, "simulated", f"Attacker moves from {here} to {host}")
        here = host
    else:
        if here == TARGET:
            event(len(path), here, path[-1], "simulated",
                  "Impact: the critical server could be reached")
        else:
            result = f"stopped at {here}"
    con.execute("UPDATE scenarios SET result = %s WHERE id = %s", (result, scenario))
    con.commit()
    return scenario
