"""python -m idhygiene --data sample_data --now 2026-12-21T06:00:00Z"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from . import checks, load, respond, suppress


def score(findings, truth):
    """Compare with a labelled answer key: how many alerts were real, how many real problems were found."""
    got = {(f["check"], f["user"]) for f in findings}
    real = {(t["check"], t["user"]) for t in truth}
    hit = len(got & real)
    return {"alerts": len(got), "real": hit, "false": len(got - real), "missed": len(real - got),
            "precision": hit / len(got) if got else 0, "recall": hit / len(real) if real else 0}


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(now, keep, hidden, expired, counts, scores):
    L = [f"# Identity hygiene report: {now:%d %b %Y}", "",
         f"Checked **{counts[0]} accounts** and **{counts[1]} sign-in and MFA events**. "
         f"**{len(keep)} findings** need attention, {len(hidden)} covered by approved exceptions.", "",
         "| Severity | Check | Account | What was found | ATT&CK |", "|---|---|---|---|---|"]
    for f in keep:
        L.append("| " + " | ".join(cell(x) for x in (f["severity"].title(), f"{f['check']} {f['title']}",
                 f["user"] or f["ip"], f["evidence"], f["attack"])) + " |")
    if scores:
        L += ["", "## Effect of tuning", "", "Measured against the labelled answer key for the synthetic data.", "",
              "| | Alerts | Real | False alerts | Missed | Precision | Recall |", "|---|---|---|---|---|---|---|"]
        for label, s in scores.items():
            L.append(f"| {label} | {s['alerts']} | {s['real']} | {s['false']} | {s['missed']} | "
                     f"{s['precision']:.0%} | {s['recall']:.0%} |")
    L += ["", "## Response plan (critical findings)", "", "Planned only. Nothing has been run.", ""]
    for f in (x for x in keep if x["severity"] == "critical"):
        L += [f"**{f['user']}: {f['title']}**", ""]
        for i, s in enumerate(respond.plan(f), 1):
            L.append(f"{i}. {s['do']}" + (" **(needs approval)**" if s["approval"] else "")
                     + (f"  \n   `{s['call']}`" if s["call"] else ""))
        L.append("")
    if hidden or expired:
        L += ["## Exceptions", ""]
        L += [f"- {h['user']}: {h['check']} hidden until {h['suppressed_by']['expires']} "
              f"({h['suppressed_by']['reason']}; owner {h['suppressed_by']['owner']})" for h in hidden]
        L += [f"- **Expired:** {r['user']} {r['check']} ended {r['expires']} and is reported again" for r in expired]
    return "\n".join(L) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(prog="idhygiene", description="Find risky accounts and sign-ins.")
    p.add_argument("--data", default="sample_data")
    p.add_argument("--config", default="config.json")
    p.add_argument("--suppressions", default="suppressions.json")
    p.add_argument("--out", default="output")
    p.add_argument("--now", help="run as if it were this time (ISO 8601); default is the real time")
    a = p.parse_args(argv)
    now = load.parse_time(a.now) or datetime.now(timezone.utc)
    cfg = json.loads(Path(a.config).read_text(encoding="utf-8"))
    accounts, events = load.load_accounts(a.data, cfg), load.load_events(a.data, cfg)
    if not accounts and not events:
        raise SystemExit(f"No export files found in {a.data}")
    rules = json.loads(Path(a.suppressions).read_text(encoding="utf-8"))
    plain = checks.run_all(accounts, events, now, cfg, tuned=False)
    keep, hidden, expired = suppress.apply(checks.run_all(accounts, events, now, cfg), rules, now.date())
    scores, key = {}, Path(a.data) / "answer_key.json"
    if key.exists():
        truth = json.loads(key.read_text(encoding="utf-8"))
        scores = {"Before tuning": score(plain, truth), "After tuning": score(keep, truth)}
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    (out / "report.md").write_text(report(now, keep, hidden, expired, (len(accounts), len(events)), scores), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps([{**f, "response": respond.plan(f)} for f in keep], indent=2), encoding="utf-8")
    print(f"{len(accounts)} accounts, {len(events)} events, {len(keep)} findings, {len(hidden)} suppressed")
    for label, s in scores.items():
        print(f"{label}: {s['alerts']} alerts, {s['false']} false, {s['missed']} missed, "
              f"precision {s['precision']:.0%}, recall {s['recall']:.0%}")
    print(f"Report: {out / 'report.md'}")


if __name__ == "__main__":
    main()
