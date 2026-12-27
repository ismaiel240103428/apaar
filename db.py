"""PostgreSQL connection and tables."""
import os

import pandas as pd
import psycopg

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id SERIAL PRIMARY KEY, started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NOT NULL, tool TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS assets (
    scan_id INT REFERENCES scans, ip TEXT, host TEXT NOT NULL,
    PRIMARY KEY (scan_id, ip));
CREATE TABLE IF NOT EXISTS reach (
    scan_id INT REFERENCES scans, src TEXT, dst TEXT,
    PRIMARY KEY (scan_id, src, dst));
CREATE TABLE IF NOT EXISTS services (
    scan_id INT REFERENCES scans, host TEXT, port INT, ip TEXT NOT NULL,
    name TEXT, version TEXT, PRIMARY KEY (scan_id, host, port));
CREATE TABLE IF NOT EXISTS cves (
    scan_id INT, host TEXT, port INT, cve TEXT, cvss REAL NOT NULL,
    PRIMARY KEY (scan_id, host, port, cve),
    FOREIGN KEY (scan_id, host, port) REFERENCES services);
CREATE TABLE IF NOT EXISTS findings (
    scan_id INT, id TEXT, host TEXT NOT NULL, port INT NOT NULL,
    title TEXT NOT NULL, fix TEXT NOT NULL, severity REAL NOT NULL,
    exploitability REAL NOT NULL, confidence REAL NOT NULL,
    likelihood DOUBLE PRECISION NOT NULL, source TEXT NOT NULL,
    PRIMARY KEY (scan_id, id),
    FOREIGN KEY (scan_id, host, port) REFERENCES services);
CREATE TABLE IF NOT EXISTS fixes (
    id SERIAL PRIMARY KEY, decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    scan_id INT NOT NULL, finding TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('rejected', 'verified', 'failed')),
    FOREIGN KEY (scan_id, finding) REFERENCES findings);
CREATE TABLE IF NOT EXISTS scenarios (
    id SERIAL PRIMARY KEY, started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    scan_id INT NOT NULL REFERENCES scans, path TEXT NOT NULL, result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scenario_events (
    id SERIAL PRIMARY KEY, scenario_id INT NOT NULL REFERENCES scenarios,
    at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), step INT NOT NULL,
    host TEXT NOT NULL, finding TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('observed', 'simulated')), detail TEXT NOT NULL);
"""


TABLES = ["scans", "assets", "reach", "services", "cves", "findings", "fixes",
          "scenarios", "scenario_events"]
NAMES = {"real": "attack_path_db", "test": "attack_path_test_db",
         "restore": "attack_path_restore_db"}


def url(which="real"):
    """Connection address of the real, test or restore database."""
    given = os.environ.get(f"APAAR_{which.upper()}_URL")
    if given:
        return given
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(path):
        raise SystemExit("No .env file. Run: bash setup_db.sh")
    with open(path) as f:
        settings = dict(line.strip().split("=", 1) for line in f if "=" in line)
    return (f"postgresql://apaar:{settings['APAAR_DB_PASSWORD']}"
            f"@localhost/{NAMES[which]}")


def connect(which="real"):
    """Open a database and make sure its tables exist."""
    con = psycopg.connect(url(which))
    if which != "restore":
        con.execute(SCHEMA)
    if which == "real":
        con.commit()
    return con


def table(con, sql, params=()):
    """Run a query and return the rows as a table."""
    cur = con.execute(sql, params)
    return pd.DataFrame(cur.fetchall(), columns=[c.name for c in cur.description])


def latest_scan(con):
    """Return the id of the newest scan, or None."""
    return con.execute("SELECT max(id) FROM scans").fetchone()[0]
