"""Walk directories and collect a record for every regular file."""
import fnmatch
import os
from dataclasses import dataclass

from fimon.hashing import sha256_file


@dataclass(frozen=True)
class FileRecord:
    path: str
    size: int
    mtime_ns: int
    mode: int
    sha256: str


def normalize(path):
    """Absolute path with forward slashes, so patterns and baselines work the same on every OS."""
    return os.path.abspath(path).replace("\\", "/")


def matches(path, patterns):
    return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)


def scan(roots, exclude=()):
    """Return ({path: FileRecord}, errors, skipped).

    Symbolic links are not followed: a link could point outside the monitored tree.
    errors is a list of (path, message); skipped counts links and special files.
    """
    records, errors, skipped = {}, [], 0
    for root in roots:
        root = normalize(root)
        if not os.path.exists(root):
            errors.append((root, "path does not exist"))
            continue
        if os.path.isfile(root):
            targets = [(os.path.dirname(root), [], [os.path.basename(root)])]
        else:
            targets = os.walk(root, followlinks=False, onerror=lambda e: errors.append((e.filename, str(e))))
        for dirpath, dirnames, filenames in targets:
            dirnames[:] = [d for d in dirnames
                           if not matches(normalize(os.path.join(dirpath, d)) + "/", exclude)]
            for name in filenames:
                full = os.path.join(dirpath, name)
                path = normalize(full)
                if matches(path, exclude):
                    continue
                if os.path.islink(full):
                    skipped += 1
                    continue
                try:
                    st = os.stat(full)
                    records[path] = FileRecord(path, st.st_size, st.st_mtime_ns, st.st_mode,
                                               sha256_file(full))
                except OSError as err:
                    errors.append((path, str(err)))
    return records, errors, skipped
