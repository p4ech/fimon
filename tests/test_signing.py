from fimon.scanner import FileRecord
from fimon.signing import sign, verify


def rec(path, sha="a" * 64):
    return FileRecord(path, 1, 0, 0o100644, sha)


def test_signature_detects_changes_in_files_scope_and_key():
    records = {"/a": rec("/a")}
    sig = sign(records, ["/r"], ["*.log"], b"key")
    assert verify(records, ["/r"], ["*.log"], b"key", sig)
    assert not verify({"/a": rec("/a", sha="b" * 64)}, ["/r"], ["*.log"], b"key", sig)
    assert not verify(records, ["/other"], ["*.log"], b"key", sig)   # scope is signed too
    assert not verify(records, ["/r"], ["*.log"], b"wrong", sig)
