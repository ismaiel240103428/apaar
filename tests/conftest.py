import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from db import connect  # noqa: E402


@pytest.fixture
def con():
    """The separate test database. Every test is rolled back."""
    con = connect(test=True)
    yield con
    con.rollback()
    con.close()
