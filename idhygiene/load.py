"""Read exports from AD, Entra ID, Okta and Duo and turn them into two simple lists.

accounts: one record per person or service account, joined across platforms by sign-in name
events:   every sign-in and MFA prompt, in one common shape, sorted by time
"""
import csv
import json
from datetime import datetime, timezone
from pathlib import Path


def parse_time(value):
    if not value:
        return None
    t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _json(path, *wrappers):
    """Load a JSON list. API responses often wrap the list, so unwrap it if needed."""
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in wrappers:
        if isinstance(data, dict) and key in data:
            data = data[key]
    if not isinstance(data, list):
        raise ValueError(f"{path.name}: expected a list of records")
    return data


def _name(value, suffix_map):
    """Same person, same key: lower case, and AD's domain mapped to the cloud domain."""
    name = (value or "").strip().lower()
    user, _, domain = name.partition("@")
    return f"{user}@{suffix_map[domain]}" if domain in suffix_map else name


def load_accounts(folder, config):
    folder, suffixes, accounts = Path(folder), config["upn_suffix_map"], {}

    def record(name):
        return accounts.setdefault(name, {
            "user": name, "platforms": {}, "last_seen": None, "created": None,
            "guest": False, "admin": False, "mfa": None, "password_set": None,
            "service": name.startswith(tuple(config["service_account_prefixes"])),
        })

    def saw(acct, last, created):
        if last and (acct["last_seen"] is None or last > acct["last_seen"]):
            acct["last_seen"] = last
        if created and (acct["created"] is None or created < acct["created"]):
            acct["created"] = created

    ad = folder / "ad_users.csv"
    if ad.exists():
        with ad.open(newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                a = record(_name(row["UserPrincipalName"], suffixes))
                a["platforms"]["AD"] = row["Enabled"].strip().lower() == "true"
                a["password_set"] = parse_time(row["PasswordLastSet"])
                saw(a, parse_time(row["LastLogonDate"]), parse_time(row["WhenCreated"]))

    for u in _json(folder / "entra_users.json", "value"):
        a = record(_name(u["userPrincipalName"], suffixes))
        a["platforms"]["Entra ID"] = bool(u["accountEnabled"])
        a["guest"] = u.get("userType") == "Guest"
        activity = u.get("signInActivity") or {}
        saw(a, parse_time(activity.get("lastSignInDateTime")), parse_time(u.get("createdDateTime")))

    for r in _json(folder / "entra_mfa.json", "value"):
        a = record(_name(r["userPrincipalName"], suffixes))
        a["mfa"], a["admin"] = bool(r["isMfaRegistered"]), bool(r["isAdmin"])

    for u in _json(folder / "okta_users.json"):
        a = record(_name(u["profile"]["login"], suffixes))
        a["platforms"]["Okta"] = u["status"] not in ("SUSPENDED", "DEPROVISIONED")
        saw(a, parse_time(u.get("lastLogin")), parse_time(u.get("created")))
    return accounts


def load_events(folder, config):
    folder, suffixes, events = Path(folder), config["upn_suffix_map"], []

    def add(source, kind, time, user, ip, result, city=None, geo=None, client=None, interactive=True):
        events.append({"source": source, "kind": kind, "time": parse_time(time),
                       "user": _name(user, suffixes), "ip": ip, "result": result,
                       "city": city, "geo": geo, "client": client, "interactive": interactive})

    for e in _json(folder / "entra_signins.json", "value"):
        loc = e.get("location") or {}
        geo = loc.get("geoCoordinates") or {}
        point = (geo["latitude"], geo["longitude"]) if geo.get("latitude") is not None else None
        code = e["status"]["errorCode"]
        # 50126 = wrong user name or password. Other codes are not password failures.
        result = "ok" if code == 0 else "bad_password" if code == 50126 else "other"
        add("Entra ID", "signin", e["createdDateTime"], e["userPrincipalName"], e["ipAddress"],
            result, loc.get("city"), point, e.get("clientAppUsed"), e.get("isInteractive", True))

    for e in _json(folder / "okta_system_log.json"):
        client = e.get("client") or {}
        ctx = client.get("geographicalContext") or {}
        geo = ctx.get("geolocation") or {}
        point = (geo["lat"], geo["lon"]) if geo.get("lat") is not None else None
        outcome, kind = e.get("outcome") or {}, None
        if e["eventType"] == "user.session.start":
            kind = "signin"
            result = ("ok" if outcome.get("result") == "SUCCESS" else
                      "bad_password" if outcome.get("reason") == "INVALID_CREDENTIALS" else "other")
        elif e["eventType"] == "user.mfa.okta_verify.deny_push":
            kind, result = "mfa", "denied"
        elif e["eventType"] == "user.authentication.auth_via_mfa" and outcome.get("result") == "SUCCESS":
            kind, result = "mfa", "ok"
        if kind:
            add("Okta", kind, e["published"], e["actor"]["alternateId"], client.get("ipAddress"),
                result, ctx.get("city"), point)

    for e in _json(folder / "duo_auth_log.json", "response", "authlogs"):
        if e.get("factor") not in ("duo_push", "verified_duo_push"):
            continue
        dev = e.get("access_device") or {}
        add("Duo", "mfa", e["isotimestamp"], e.get("email") or e["user"]["name"], dev.get("ip"),
            "ok" if e["result"] == "success" else "denied", (dev.get("location") or {}).get("city"))
    return sorted(events, key=lambda e: e["time"])
