# fimon

![Tests](https://github.com/p4ech/fimon/actions/workflows/tests.yml/badge.svg)

A small file integrity monitor in Python (standard library only). It takes a snapshot of the monitored files (SHA-256, size, permissions), stores it in SQLite and reports files that were added, modified or deleted since then. The snapshot can be signed with HMAC, so that tampering with the database is detected.

## Why a signed baseline
A monitor that trusts its own database can be fooled: an attacker who modifies a file can also rewrite its hash in the baseline, and the next check reports nothing. With `FIMON_KEY` set, the baseline (files, monitored paths and exclude patterns) is signed with HMAC-SHA256 and the signature is verified on every check.

## Features
- SHA-256 of every file, read in chunks (large files do not fill the memory)
- Added, modified, deleted files and permission changes
- Severity: changes in `critical` paths are HIGH, other changes MEDIUM, permission-only changes LOW
- Modification time alone is not a change; content is what counts
- Symbolic links are not followed (a link could point outside the monitored tree)
- Text or JSON report, `watch` mode that prints each change once
- Works on Windows and Linux (tests run on both in CI)

## How it works
1. `fimon init` scans the configured paths, hashes every file, stores the result in SQLite and signs it with HMAC (if `FIMON_KEY` is set).
2. `fimon check` verifies the signature, scans the same paths again, compares both states and prints the differences.
3. The exit code tells scripts and CI what happened.

| Exit code | Meaning |
|---|---|
| 0 | no changes |
| 1 | changes found |
| 2 | error, including a signature that does not match |

## Install
Requires Python 3.11 or newer (it uses `tomllib`).
```bash
git clone https://github.com/p4ech/fimon.git
cd fimon
pip install -e .
```
If the `fimon` command is not found (on Windows the Python `Scripts` folder is often not on `PATH`), use `python -m fimon` instead.

## Configuration
Copy `fimon.example.toml` to `fimon.toml` and adjust it:

```toml
[fimon]
database = "fimon.db"
paths = ["D:/fimon-test"]
exclude = ["*.log"]
critical = ["*/app.conf", "*.exe"]
```

| Option | Meaning |
|---|---|
| `database` | path of the SQLite baseline |
| `paths` | directories or files to monitor (used by `init`) |
| `exclude` | glob patterns that are never monitored |
| `critical` | glob patterns whose changes are reported as HIGH |

Patterns are matched against the full path with forward slashes. The signing key is read only from the `FIMON_KEY` environment variable; never put it in the config file or in the repository.

## Usage
```bash
export FIMON_KEY="<a long random secret>"   # PowerShell: $env:FIMON_KEY = "<a long random secret>"
fimon init                  # create and sign the baseline
fimon check                 # compare with the baseline
fimon check --json          # machine-readable report
fimon check --update        # accept the current state as the new baseline
fimon watch --interval 60   # check every 60 s, print each new change once
```

## Example output
Tested on Windows 11 with Python 3.15, monitoring a folder with two files.

**1. Baseline, then a check with no changes (exit code 0)**
```
PS> fimon init
Baseline saved to fimon.db: 2 files, 0 read errors, 0 links/special files skipped, signed: yes
PS> fimon check
=== fimon check ===
Baseline: fimon.db (created 2026-12-18T22:23:52Z, signed: yes)
Scanned: 2 files, read errors: 0

Changes (0):
  none
```

**2. After modifying, adding and deleting files (exit code 1)**
`app.conf` matches a `critical` pattern, so its change is reported as HIGH and listed first.
```
PS> fimon check
=== fimon check ===
Baseline: fimon.db (created 2026-12-18T22:23:52Z, signed: yes)
Scanned: 2 files, read errors: 0

Changes (3):
  HIGH   MODIFIED  D:/fimon-test/app.conf  (sha256 d71709fa -> 5fc4e5b3, size 10 -> 10)
  MEDIUM DELETED   D:/fimon-test/a.txt  (size was 7)
  MEDIUM ADDED     D:/fimon-test/new.txt  (size 3)
```

**3. Tampering with the database (exit code 2)**
To hide the modified `app.conf`, the hash of that file is overwritten directly in the SQLite database:
```python
import sqlite3
con = sqlite3.connect("fimon.db")
con.execute("UPDATE files SET sha256 = ? WHERE path LIKE '%app.conf'", ("f" * 64,))
con.commit()
```
The next check refuses to trust the baseline:
```
PS> fimon check
fimon: error: baseline signature does not match: the database was modified or the key is wrong
```

## Design decisions
- **The scope is part of the signed baseline.** `check` scans the paths and exclude patterns stored in the baseline, not the ones from the config file, so editing the config cannot hide a directory.
- **`init` refuses to overwrite an existing baseline** without `--force`.
- **The database is opened read-only** during a check.
- **Always hashing** (no shortcut by size and modification time), because timestamps can be forged.

## Project structure
```
fimon/
  hashing.py    SHA-256 of a file, read in chunks
  scanner.py    directory walk, exclude patterns, no symbolic links
  store.py      baseline in SQLite
  compare.py    added, modified, deleted files and mode changes
  signing.py    HMAC signature of the baseline
  config.py     TOML configuration
  report.py     text and JSON reports
  cli.py        init, check, watch
tests/          one test file per module, run on Linux and Windows in CI
```

## Tests
```bash
pip install pytest
python -m pytest
```
One test (symbolic links) is skipped on Windows because creating links there needs elevated privileges; it runs on Linux in CI.

## Limitations
- Polling, not real-time: a change is seen at the next check
- Whoever has the key can re-sign a forged baseline, and an attacker with full control of the machine can modify fimon itself. Keep the key and the baseline away from the monitored host when possible
- Only content and basic permission bits are tracked (no owner, ACLs or alternate data streams)
- Every file is hashed on every check, which is slow for very large trees
- The whole baseline is held in memory

## Ideas for improvement
- Real-time monitoring (inotify on Linux, ReadDirectoryChangesW on Windows)
- HTML report
- Sending alerts to syslog or Wazuh
- A `--fast` mode (compare size and mtime first) with the trade-off documented
- Tracking Windows ACLs
