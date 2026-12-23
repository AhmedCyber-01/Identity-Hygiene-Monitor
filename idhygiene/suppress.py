"""Approved exceptions. Each one needs a reason, an owner and an end date, and stops working after it."""
from datetime import date

REQUIRED = ("check", "user", "reason", "owner", "expires")


def apply(findings, rules, today):
    active, expired = {}, []
    for r in rules:
        missing = [k for k in REQUIRED if not r.get(k)]
        if missing:
            raise ValueError(f"Suppression for {r.get('user', '?')} is missing: {', '.join(missing)}")
        if date.fromisoformat(r["expires"]) < today:
            expired.append(r)
        else:
            active[(r["check"], r["user"].lower())] = r
    keep, hidden = [], []
    for f in findings:
        rule = active.get((f["check"], f["user"]))
        hidden.append({**f, "suppressed_by": rule}) if rule else keep.append(f)
    return keep, hidden, expired
