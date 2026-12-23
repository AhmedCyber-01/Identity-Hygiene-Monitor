"""The checks. HY = account hygiene, DT = suspicious sign-in activity.

With tuned=False the DT checks run in their plain textbook form. With tuned=True they
use what we know about our own network to drop common false positives.
"""
from collections import defaultdict
from datetime import timedelta
from math import asin, cos, radians, sin, sqrt

LEGACY = ("imap", "pop", "smtp", "exchange activesync", "mapi", "other clients")


def finding(check, title, severity, user, evidence, ip=None, attack=None):
    return {"check": check, "title": title, "severity": severity, "user": user,
            "ip": ip, "attack": attack, "evidence": evidence}


def distance_km(a, b):
    la1, lo1, la2, lo2 = map(radians, (*a, *b))
    h = sin((la2 - la1) / 2) ** 2 + cos(la1) * cos(la2) * sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371 * asin(sqrt(min(1, h)))


# ---------- account hygiene ----------

def hygiene(accounts, now, cfg):
    out = []
    for a in accounts.values():
        user, on = a["user"], [p for p, active in a["platforms"].items() if active]
        cloud_on = [p for p in on if p != "AD"]
        if a["platforms"].get("AD") is False and cloud_on:
            out.append(finding("HY-01", "Leaver still active in the cloud", "critical" if a["admin"] else "high",
                               user, f"Disabled in AD but still active in {', '.join(cloud_on)}", attack="T1078.004"))
            continue  # fixing this fixes the rest for this account
        if not on:
            continue
        if a["mfa"] is False and not a["service"] and not a["guest"]:
            out.append(finding("HY-03", "No MFA registered", "critical" if a["admin"] else "medium", user,
                               "Admin account without MFA" if a["admin"] else "Account has no MFA method",
                               attack="T1078.004"))
        limit = cfg["guest_dormant_days"] if a["guest"] else cfg["dormant_days"]
        seen = a["last_seen"] or a["created"]
        if seen and (now - seen).days > limit:
            what = "Last sign-in" if a["last_seen"] else "Never signed in, created"
            check, title = ("HY-05", "Stale guest account") if a["guest"] else ("HY-02", "Dormant account")
            out.append(finding(check, title, "high" if a["admin"] else "low" if a["guest"] else "medium", user,
                               f"{what} {(now - seen).days} days ago, still active in {', '.join(on)}",
                               attack="T1078"))
        if a["service"] and a["password_set"] and (now - a["password_set"]).days > cfg["service_password_days"]:
            out.append(finding("HY-04", "Old service account password", "medium", user,
                               f"Password is {(now - a['password_set']).days} days old", attack="T1078.002"))
    return out


# ---------- sign-in activity ----------

def mfa_fatigue(events, cfg, tuned):
    """Many refused pushes in a short time. An approval straight after is the worst case."""
    out, by_user = [], defaultdict(list)
    for e in events:
        if e["kind"] == "mfa":
            by_user[e["user"]].append(e)
    window = timedelta(minutes=cfg["mfa_window_minutes"])
    for user, evs in by_user.items():
        best, start = [], 0
        denied = [e for e in evs if e["result"] == "denied"]
        for end, e in enumerate(denied):
            while e["time"] - denied[start]["time"] > window:
                start += 1
            if end - start + 1 > len(best):
                best = denied[start:end + 1]
        if len(best) < cfg["mfa_denied_pushes"]:
            continue
        last = best[-1]["time"]
        approved = next((e for e in evs if e["result"] == "ok" and last < e["time"] <= last + window), None)
        text = f"{len(best)} refused pushes from {best[0]['time']:%d %b %H:%M} UTC"
        text += f", then one approved at {approved['time']:%H:%M}" if approved else ", none approved"
        out.append(finding("DT-01", "MFA push fatigue", "critical" if approved else "high", user, text,
                           best[-1]["ip"], "T1621"))
    return out


def impossible_travel(events, cfg, tuned):
    """Two sign-ins too far apart for the time between them."""
    out, last, reported = [], {}, set()
    trusted = set(cfg["trusted_egress_ips"]) if tuned else set()
    for e in events:
        # A company VPN makes people appear in the VPN's city, so it says nothing about where they are.
        if e["kind"] != "signin" or e["result"] != "ok" or not e["geo"] or e["ip"] in trusted:
            continue
        prev, user = last.get(e["user"]), e["user"]
        last[user] = e
        if not prev or user in reported:
            continue
        km = distance_km(prev["geo"], e["geo"])
        hours = max((e["time"] - prev["time"]).total_seconds() / 3600, 1 / 60)
        if km >= cfg["travel_min_km"] and km / hours > cfg["travel_max_kmh"]:
            reported.add(user)
            out.append(finding("DT-02", "Impossible travel", "high", user,
                               f"{prev['city']} to {e['city']} ({km:,.0f} km) in {hours:.1f} h "
                               f"[{prev['source']}, then {e['source']}]", e["ip"], "T1078.004"))
    return out


def password_spray(events, cfg, tuned):
    """One address trying wrong passwords on many accounts."""
    out, by_ip = [], defaultdict(list)
    for e in events:
        if e["kind"] == "signin":
            by_ip[e["ip"]].append(e)
    window, typo = timedelta(minutes=cfg["spray_window_minutes"]), timedelta(minutes=cfg["typo_minutes"])
    for ip, evs in by_ip.items():
        failed = [e for e in evs if e["result"] == "bad_password"]
        worked = [e for e in evs if e["result"] == "ok"]
        if tuned:
            # Someone who mistypes and then gets in soon after, from the office, is not an attacker.
            office = ip in cfg["trusted_egress_ips"]
            failed = [f for f in failed if not (office and any(
                w["user"] == f["user"] and timedelta(0) < w["time"] - f["time"] <= typo for w in worked))]
        start, users = 0, set()
        for end, e in enumerate(failed):
            while e["time"] - failed[start]["time"] > window:
                start += 1
            hit = {f["user"] for f in failed[start:end + 1]}
            users = max(users, hit, key=len)
        if len(users) < cfg["spray_users"]:
            continue
        begin = min(f["time"] for f in failed)
        broken = sorted({w["user"] for w in worked if w["user"] in users and w["time"] > begin})
        text = f"{len(users)} accounts tried from one address within {cfg['spray_window_minutes']} minutes"
        for user in broken or [None]:
            out.append(finding("DT-03", "Password spray", "critical" if user else "high", user,
                               text + ("; this account was then signed in to" if user else "; no account got in"),
                               ip, "T1110.003"))
    return out


def legacy_auth(events, cfg, tuned):
    """Old mail protocols cannot do MFA, so a working password is enough."""
    seen = {}
    for e in events:
        if e["kind"] == "signin" and e["result"] == "ok" and (e["client"] or "").lower().startswith(LEGACY):
            seen.setdefault(e["user"], []).append(e)
    return [finding("DT-04", "Legacy sign-in without MFA", "medium", u,
                    f"{len(v)} sign-in(s) using {v[-1]['client']}", v[-1]["ip"], "T1078.004")
            for u, v in seen.items()]


def service_signin(events, accounts, cfg):
    """A person using a service account."""
    seen = {}
    for e in events:
        if (e["kind"] == "signin" and e["result"] == "ok" and e["interactive"]
                and accounts.get(e["user"], {}).get("service")):
            seen.setdefault(e["user"], []).append(e)
    return [finding("DT-05", "Interactive sign-in by a service account", "high", u,
                    f"{len(v)} interactive sign-in(s), last from {v[-1]['city'] or v[-1]['ip']}",
                    v[-1]["ip"], "T1078.002") for u, v in seen.items()]


def run_all(accounts, events, now, cfg, tuned=True):
    out = hygiene(accounts, now, cfg)
    for check in (mfa_fatigue, impossible_travel, password_spray, legacy_auth):
        out += check(events, cfg, tuned)
    out += service_signin(events, accounts, cfg)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda f: (order[f["severity"]], f["check"], f["user"] or ""))
