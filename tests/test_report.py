import pytest
from psycopg.errors import CheckViolation

from report import risk_reduction


def test_risk_reduction():
    assert risk_reduction({"risk": 8.0}, {"risk": 2.0}) == "75%"


def test_zero_baseline_is_not_applicable():
    assert risk_reduction({"risk": 0}, {"risk": 0}) == "n/a"


def test_database_refuses_unknown_fix_result(con):
    with pytest.raises(CheckViolation):
        con.execute("INSERT INTO fixes (scan_id, finding, result) VALUES (1, 'x', 'maybe')")
