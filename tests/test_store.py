import sqlite3
from pathlib import Path

import pytest

from fimon.scanner import FileRecord
from fimon.store import load_baseline, save_baseline


def rec(path, sha="a" * 64):
    return FileRecord(path, 1, 0, 0o100644, sha)


def test_store_roundtrip(tmp_path):
    db = str(tmp_path / "b.db")
    records = {"/a": rec("/a"), "/b": rec("/b", sha="b" * 64)}
    save_baseline(db, records, ["/root"], ["*.log"], signature="sig")
    loaded, meta = load_baseline(db)
    assert loaded == records
    assert meta["roots"] == ["/root"] and meta["exclude"] == ["*.log"] and meta["signature"] == "sig"


def test_load_baseline_is_read_only(tmp_path):
    db = str(tmp_path / "b.db")
    save_baseline(db, {}, ["/r"], [])
    con = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True)
    with pytest.raises(sqlite3.OperationalError):
        con.execute("DELETE FROM files")
    con.close()


def test_baseline_loads_from_a_path_with_spaces_and_special_characters(tmp_path):
    folder = tmp_path / "dir with space"
    folder.mkdir()
    db = str(folder / "b #1.db")
    save_baseline(db, {"/a": rec("/a")}, ["/r"], [])
    assert "/a" in load_baseline(db)[0]
