"""Sign the baseline with HMAC-SHA256, so that tampering with the database is detected.

Without a signature an attacker with write access to the database could simply replace the
baseline with the modified files and fimon would report nothing.
"""
import hashlib
import hmac
import json
import os

KEY_ENV = "FIMON_KEY"


def get_key():
    value = os.environ.get(KEY_ENV)
    return value.encode("utf-8") if value else None


def canonical(records, roots, exclude):
    """Stable byte representation of everything the baseline claims."""
    payload = {
        "roots": sorted(roots),
        "exclude": sorted(exclude),
        "files": [[r.path, r.size, r.mtime_ns, r.mode, r.sha256]
                  for r in sorted(records.values(), key=lambda r: r.path)],
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign(records, roots, exclude, key):
    return hmac.new(key, canonical(records, roots, exclude), hashlib.sha256).hexdigest()


def verify(records, roots, exclude, key, signature):
    return hmac.compare_digest(sign(records, roots, exclude, key), signature)
