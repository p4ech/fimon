import hashlib
import os
import sys

import pytest

from fimon.hashing import sha256_file
from fimon.scanner import scan


def test_sha256_matches_hashlib(tmp_path):
    f = tmp_path / "a.bin"
    data = b"x" * (3 * 1024 * 1024 + 17)  # bigger than one read chunk
    f.write_bytes(data)
    assert sha256_file(f) == hashlib.sha256(data).hexdigest()


def test_scan_collects_files_and_respects_exclude(tmp_path):
    (tmp_path / "keep.txt").write_text("1")
    (tmp_path / "skip.log").write_text("2")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("3")
    records, errors, skipped = scan([tmp_path], exclude=["*.log", "*/.git/*"])
    names = sorted(p.rsplit("/", 1)[1] for p in records)
    assert names == ["keep.txt"] and not errors


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_scan_does_not_follow_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("s")
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "real.txt").write_text("r")
    os.symlink(outside, watched / "link_dir")
    os.symlink(outside / "secret.txt", watched / "link_file")
    records, _, skipped = scan([watched])
    assert [p.rsplit("/", 1)[1] for p in records] == ["real.txt"]
    assert skipped == 1  # the file link; the directory link is not walked into


def test_scan_reports_missing_root(tmp_path):
    records, errors, _ = scan([tmp_path / "nope"])
    assert not records and errors and "does not exist" in errors[0][1]
