"""Compare a baseline with the current state."""
from dataclasses import dataclass

from fimon.scanner import matches

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


@dataclass(frozen=True)
class Change:
    kind: str       # added, modified, deleted, mode
    path: str
    severity: str   # HIGH, MEDIUM, LOW
    detail: str


def diff(old, new, critical=()):
    """Return the list of changes between two {path: FileRecord} dicts.

    A change in a critical path (patterns from the config) is HIGH, other changes are MEDIUM.
    A change of permissions alone is LOW. A changed modification time with the same hash is
    ignored, because it is not a change of content.
    """
    changes = []

    def severity(path, normal="MEDIUM"):
        return "HIGH" if matches(path, critical) else normal

    for path in sorted(new.keys() - old.keys()):
        changes.append(Change("added", path, severity(path), f"size {new[path].size}"))
    for path in sorted(old.keys() - new.keys()):
        changes.append(Change("deleted", path, severity(path), f"size was {old[path].size}"))
    for path in sorted(old.keys() & new.keys()):
        a, b = old[path], new[path]
        if a.sha256 != b.sha256:
            changes.append(Change("modified", path, severity(path),
                                  f"sha256 {a.sha256[:8]} -> {b.sha256[:8]}, size {a.size} -> {b.size}"))
        elif a.mode != b.mode:
            changes.append(Change("mode", path, severity(path, "LOW"),
                                  f"mode {oct(a.mode & 0o7777)} -> {oct(b.mode & 0o7777)}"))
    changes.sort(key=lambda c: (SEVERITY_ORDER[c.severity], c.path))
    return changes
