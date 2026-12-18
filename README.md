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
- Exit codes for scripts and CI: 0 no changes, 1 changes found, 2 error (including a bad signature)
- Text or JSON report, `watch` mode that prints each change once
- Works on Windows and Linux (tests run on both in CI)

## Install
```bash
git clone https://github.com/p4ech/fimon.git
cd fimon
pip install -e .
```

## Usage
Copy `fimon.example.toml` to `fimon.toml`, set the paths, then:
```bash
export FIMON_KEY="a long random secret"   # PowerShell: $env:FIMON_KEY = "..."
fimon init                  # create and sign the baseline
fimon check                 # compare with the baseline
fimon check --json          # machine-readable report
fimon check --update        # accept the current state as the new baseline
fimon watch --interval 60   # check every 60 s, print each new change once
```

## Example output
(wklej tu prawdziwy wynik z terminala)

## Design decisions
- **The scope is part of the signed baseline.** `check` scans the paths and exclude patterns stored in the baseline, not the ones from the config file, so editing the config cannot hide a directory.
- **`init` refuses to overwrite an existing baseline** without `--force`.
- **The database is opened read-only** during a check.
- **Always hashing** (no shortcut by size and modification time), because timestamps can be forged.

## Tests
```bash
pip install pytest
python -m pytest
```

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
