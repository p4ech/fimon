"""Output formats."""
import json


def text_report(changes, scanned, errors, meta, db_path, signed):
    lines = ["=== fimon check ===",
             f"Baseline: {db_path} (created {meta['created']}, signed: {'yes' if signed else 'no'})",
             f"Scanned: {scanned} files, read errors: {len(errors)}", ""]
    lines.append(f"Changes ({len(changes)}):")
    if not changes:
        lines.append("  none")
    for c in changes:
        lines.append(f"  {c.severity:<6} {c.kind.upper():<9} {c.path}  ({c.detail})")
    for path, message in errors:
        lines.append(f"  ERROR  {path}: {message}")
    return "\n".join(lines)


def json_report(changes, scanned, errors, meta, signed):
    return json.dumps({
        "baseline": {"created": meta["created"], "signed": signed, "roots": meta["roots"]},
        "scanned": scanned,
        "errors": [{"path": p, "message": m} for p, m in errors],
        "changes": [c.__dict__ for c in changes],
    }, indent=2)
