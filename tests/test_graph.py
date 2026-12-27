import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from graph import find_paths


@pytest.fixture
def db():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE reach (src TEXT, dst TEXT)")
    con.execute("CREATE TABLE findings (id TEXT, host TEXT, likelihood REAL, status TEXT)")
    con.executemany("INSERT INTO reach VALUES (?,?)",
                    [("attacker", "meta"), ("meta", "app"), ("app", "db")])
    con.executemany("INSERT INTO findings VALUES (?,?,?,'open')", [
        ("meta:21", "meta", 0.9), ("meta:139", "meta", 0.5),
        ("app:8080", "app", 0.27), ("db:8080", "db", 0.27)])
    return con


def test_paths_are_ranked(db):
    assert find_paths(db) == [
        (0.66, ["meta:21", "app:8080", "db:8080"]),
        (0.36, ["meta:139", "app:8080", "db:8080"])]


def test_choke_point_removes_every_path(db):
    assert find_paths(db, ignore="app:8080") == []


def test_fixing_one_entry_leaves_the_other(db):
    assert len(find_paths(db, ignore="meta:21")) == 1


def test_connection_without_finding_is_not_a_path(db):
    db.execute("DELETE FROM findings WHERE host='app'")
    assert find_paths(db) == []


def test_finding_without_connection_is_not_a_path(db):
    db.execute("DELETE FROM reach WHERE src='meta'")
    assert find_paths(db) == []


def test_fixed_finding_is_ignored(db):
    db.execute("UPDATE findings SET status='fixed' WHERE id='db:8080'")
    assert find_paths(db) == []
