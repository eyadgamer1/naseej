import pytest

from naseej.db import DB


@pytest.fixture
def db(tmp_path):
    d = DB(tmp_path / "t.db")
    yield d
    d.close()
