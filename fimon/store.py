"""Baseline storage in SQLite."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fimon.scanner import FileRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def save_baseline(db_path, records, roots, exclude, signature=""):
    """Replace the stored baseline in one transaction."""
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = {"roots": json.dumps(sorted(roots)), "exclude": json.dumps(sorted(exclude)),
            "created": created, "signature": signature}
    with sqlite3.connect(db_path) as con:
        con.executescript(SCHEMA)
        con.execute("DELETE FROM files")
        con.execute("DELETE FROM meta")
        con.executemany("INSERT INTO files VALUES (?, ?, ?, ?, ?)",
                        [(r.path, r.size, r.mtime_ns, r.mode, r.sha256) for r in records.values()])
        con.executemany("INSERT INTO meta VALUES (?, ?)", list(meta.items()))
    con.close()


def load_baseline(db_path):
    """Return (records, meta). meta has roots, exclude (lists), created and signature (str)."""
    # a proper file URI (percent-encoded, forward slashes) also works for Windows paths
    con = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT path, size, mtime_ns, mode, sha256 FROM files").fetchall()
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
    finally:
        con.close()
    records = {row[0]: FileRecord(*row) for row in rows}
    meta["roots"] = json.loads(meta.get("roots", "[]"))
    meta["exclude"] = json.loads(meta.get("exclude", "[]"))
    meta.setdefault("signature", "")
    meta.setdefault("created", "unknown")
    return records, meta
