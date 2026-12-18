"""Command line interface: init, check, watch."""
import argparse
import os
import sqlite3
import sys
import time

from fimon.compare import diff
from fimon.config import load_config
from fimon.report import json_report, text_report
from fimon.scanner import scan
from fimon.signing import KEY_ENV, get_key, sign, verify
from fimon.store import load_baseline, save_baseline

EXIT_OK, EXIT_CHANGES, EXIT_ERROR = 0, 1, 2


class FimonError(Exception):
    pass


def cmd_init(args):
    cfg = load_config(args.config)
    if not cfg.paths:
        raise FimonError("no paths to monitor: set 'paths' in the config file")
    if os.path.exists(cfg.database) and not args.force:
        raise FimonError(f"{cfg.database} already exists; use --force to replace the baseline")
    records, errors, skipped = scan(cfg.paths, cfg.exclude)
    key = get_key()
    signature = sign(records, cfg.paths, cfg.exclude, key) if key else ""
    save_baseline(cfg.database, records, cfg.paths, cfg.exclude, signature)
    print(f"Baseline saved to {cfg.database}: {len(records)} files, {len(errors)} read errors, "
          f"{skipped} links/special files skipped, signed: {'yes' if key else 'no'}")
    if not key:
        print(f"Warning: {KEY_ENV} is not set, so the baseline is NOT signed and tampering with "
              f"the database would go unnoticed.", file=sys.stderr)
    for path, message in errors:
        print(f"  ERROR {path}: {message}", file=sys.stderr)
    return EXIT_OK


def check_once(cfg, db_path):
    """Return (changes, scanned, errors, meta, signed) or raise FimonError."""
    if not os.path.exists(db_path):
        raise FimonError(f"{db_path} not found; run 'fimon init' first")
    try:
        old, meta = load_baseline(db_path)
    except sqlite3.Error as err:
        raise FimonError(f"cannot read baseline {db_path}: {err}")
    key = get_key()
    signed = bool(meta["signature"])
    if signed:
        if not key:
            raise FimonError(f"the baseline is signed, but {KEY_ENV} is not set")
        if not verify(old, meta["roots"], meta["exclude"], key, meta["signature"]):
            raise FimonError("baseline signature does not match: the database was modified "
                             "or the key is wrong")
    elif key:
        print("Warning: the baseline is not signed, so it cannot be trusted.", file=sys.stderr)
    # the scope (roots and exclude patterns) comes from the signed baseline, not from the config
    new, errors, _ = scan(meta["roots"], meta["exclude"])
    return diff(old, new, cfg.critical), len(new), errors, meta, signed


def cmd_check(args):
    cfg = load_config(args.config)
    changes, scanned, errors, meta, signed = check_once(cfg, cfg.database)
    if args.json:
        print(json_report(changes, scanned, errors, meta, signed))
    else:
        print(text_report(changes, scanned, errors, meta, cfg.database, signed))
    if args.update and changes:
        new, _, _ = scan(meta["roots"], meta["exclude"])
        key = get_key()
        signature = sign(new, meta["roots"], meta["exclude"], key) if key else ""
        save_baseline(cfg.database, new, meta["roots"], meta["exclude"], signature)
        print("Baseline updated: the changes above are now accepted.", file=sys.stderr)
    return EXIT_CHANGES if changes else EXIT_OK


def cmd_watch(args):
    cfg = load_config(args.config)
    reported = set()
    rounds = 0
    while True:
        changes, scanned, errors, meta, signed = check_once(cfg, cfg.database)
        fresh = [c for c in changes if (c.kind, c.path, c.detail) not in reported]
        for c in fresh:
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {c.severity:<6} {c.kind.upper():<9} {c.path}  ({c.detail})",
                  flush=True)
            reported.add((c.kind, c.path, c.detail))
        rounds += 1
        if args.count and rounds >= args.count:
            return EXIT_CHANGES if reported else EXIT_OK
        time.sleep(args.interval)


def build_parser():
    parser = argparse.ArgumentParser(prog="fimon", description="File integrity monitor.")
    parser.add_argument("-c", "--config", default="fimon.toml", help="config file (default: fimon.toml)")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create the baseline")
    init.add_argument("--force", action="store_true", help="replace an existing baseline")
    init.set_defaults(func=cmd_init)

    check = sub.add_parser("check", help="compare the current state with the baseline")
    check.add_argument("--json", action="store_true", help="print the report as JSON")
    check.add_argument("--update", action="store_true", help="accept the changes as the new baseline")
    check.set_defaults(func=cmd_check)

    watch = sub.add_parser("watch", help="check repeatedly and print new changes")
    watch.add_argument("--interval", type=int, default=60, help="seconds between checks (default: 60)")
    watch.add_argument("--count", type=int, default=0, help="stop after N checks (default: run forever)")
    watch.set_defaults(func=cmd_watch)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (FimonError, OSError, ValueError) as err:
        print(f"fimon: error: {err}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
