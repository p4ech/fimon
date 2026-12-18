from fimon.compare import diff
from fimon.scanner import FileRecord


def rec(path, sha="a" * 64, size=1, mode=0o100644):
    return FileRecord(path, size, 0, mode, sha)


def test_diff_added_deleted_modified():
    old = {"/a": rec("/a"), "/b": rec("/b"), "/c": rec("/c", sha="b" * 64)}
    new = {"/a": rec("/a"), "/c": rec("/c", sha="c" * 64), "/d": rec("/d")}
    kinds = {(c.kind, c.path) for c in diff(old, new)}
    assert kinds == {("deleted", "/b"), ("modified", "/c"), ("added", "/d")}


def test_diff_ignores_mtime_only_change():
    old = {"/a": FileRecord("/a", 1, 100, 0o100644, "a" * 64)}
    new = {"/a": FileRecord("/a", 1, 999, 0o100644, "a" * 64)}
    assert diff(old, new) == []


def test_diff_mode_change_is_low_and_critical_is_high():
    old = {"/etc/hosts": rec("/etc/hosts"), "/tmp/x": rec("/tmp/x")}
    new = {"/etc/hosts": rec("/etc/hosts", sha="f" * 64), "/tmp/x": rec("/tmp/x", mode=0o100777)}
    by_path = {c.path: c for c in diff(old, new, critical=["*/hosts"])}
    assert by_path["/etc/hosts"].severity == "HIGH"
    assert by_path["/tmp/x"].kind == "mode" and by_path["/tmp/x"].severity == "LOW"
