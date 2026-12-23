"""Create the synthetic company in sample_data/. All people, domains and addresses are invented.

Field names follow the real exports: Get-ADUser CSV, Microsoft Graph, Okta System Log and Duo Admin API v2.
IP addresses come from the ranges reserved for documentation. Same seed, same data every time.
"""
import csv
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

R = random.Random(7)
NOW = datetime(2026, 12, 21, 6, 0, tzinfo=timezone.utc)
OUT = Path(__file__).resolve().parent.parent / "sample_data"
CITY = {"Hyderabad": ("IN", 17.385, 78.487), "Bengaluru": ("IN", 12.972, 77.595), "Pune": ("IN", 18.520, 73.857),
        "Frankfurt": ("DE", 50.110, 8.682), "Sao Paulo": ("BR", -23.550, -46.633), "Singapore": ("SG", 1.352, 103.820),
        "Warsaw": ("PL", 52.230, 21.011)}
OFFICE, VPN = "203.0.113.10", "203.0.113.20"   # VPN exits in Frankfurt
iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
ago = lambda days: NOW - timedelta(days=days, hours=R.randint(1, 9))
uid = lambda: str(uuid.UUID(int=R.getrandbits(128)))

ad, entra, mfa, okta, signins, oktalog, duo, key = [], [], [], [], [], [], [], []


def person(user, seen=1, ad_on=True, cloud_on=True, has_mfa=True, admin=False, pwd=40, created=700):
    upn = f"{user}@corp.example"
    last = ago(seen)
    ad.append([user, f"{user}@corp.local", ad_on, iso(last), iso(ago(pwd)), iso(ago(created))])
    entra.append({"id": uid(), "userPrincipalName": upn, "userType": "Member", "accountEnabled": cloud_on,
                  "createdDateTime": iso(ago(created)), "signInActivity": {"lastSignInDateTime": iso(last)}})
    mfa.append({"userPrincipalName": upn, "isAdmin": admin, "isMfaRegistered": has_mfa})
    okta.append({"id": "00u" + uid()[:8], "status": "ACTIVE" if cloud_on else "DEPROVISIONED",
                 "created": iso(ago(created)), "lastLogin": iso(last), "profile": {"login": upn, "email": upn}})
    return upn


def entra_in(upn, t, ip, city, code=0, client="Browser", interactive=True):
    c, lat, lon = CITY[city]
    signins.append({"id": uid(), "createdDateTime": iso(t), "userPrincipalName": upn, "appDisplayName": "Office 365",
                    "ipAddress": ip, "clientAppUsed": client, "isInteractive": interactive,
                    "status": {"errorCode": code, "failureReason": "Invalid username or password." if code == 50126 else None},
                    "location": {"city": city, "countryOrRegion": c, "geoCoordinates": {"latitude": lat, "longitude": lon}}})


def okta_ev(upn, t, ip, city, kind="user.session.start", result="SUCCESS", reason=None):
    c, lat, lon = CITY[city]
    oktalog.append({"uuid": uid(), "published": iso(t), "eventType": kind, "actor": {"type": "User", "alternateId": upn},
                    "client": {"ipAddress": ip, "geographicalContext": {"city": city, "country": c, "geolocation": {"lat": lat, "lon": lon}}},
                    "outcome": {"result": result, "reason": reason}})


def duo_ev(upn, t, ip, city, result="success", reason="user_approved"):
    duo.append({"txid": uid(), "isotimestamp": t.isoformat(), "timestamp": int(t.timestamp()), "event_type": "authentication",
                "factor": "duo_push", "result": result, "reason": reason, "email": upn, "user": {"name": upn.split("@")[0]},
                "access_device": {"ip": ip, "location": {"city": city, "country": CITY[city][0]}}})


def bad(check, *users):
    key.extend({"check": check, "user": u} for u in users)


# ---- ordinary staff ----
first = "aarav asha bhavya chetan divya esha farhan gita harsh isha jatin kavya laksh mohan nisha om pooja rahul sana tarun uma varun yash zoya".split()
last_ = "reddy nair patel khan das".split()
staff = [person(f"{f}.{l}", seen=R.randint(1, 20), created=R.randint(200, 1500)) for l in last_[:4] for f in first]
home = {u: R.choice(["Hyderabad", "Bengaluru", "Pune"]) for u in staff}
for day in range(1, 8):
    base = (NOW - timedelta(days=day)).replace(hour=3, minute=30)
    if base.weekday() > 4:
        continue
    for u in staff:
        if R.random() < .15:
            continue
        t = base + timedelta(minutes=R.randint(0, 90))
        ip = OFFICE if home[u] == "Hyderabad" else f"198.51.100.{staff.index(u) + 1}"
        entra_in(u, t, ip, home[u])
        okta_ev(u, t + timedelta(minutes=R.randint(1, 30)), ip, home[u])
        if R.random() < .5:
            duo_ev(u, t + timedelta(minutes=1), ip, home[u])

# ---- account hygiene problems ----
bad("HY-01", person("vikram.shetty", seen=12, ad_on=False), person("anita.bose", seen=3, ad_on=False),
    person("old.admin", seen=30, ad_on=False, admin=True))
bad("HY-02", person("temp.audit", seen=190), person("dev.kulkarni", seen=130), person("lab.user2", seen=240))
bad("HY-03", person("kiran.admin", admin=True, has_mfa=False), person("ritu.sen", has_mfa=False), person("sam.george", has_mfa=False))
for name, pwd in (("svc-reports", 900), ("svc-print", 610)):
    ad.append([name, f"{name}@corp.local", True, iso(ago(1)), iso(ago(pwd)), iso(ago(1200))])
    bad("HY-04", f"{name}@corp.example")
for i, days in enumerate((75, 140, 10)):
    upn = f"partner{i + 1}_vendor.example#ext#@corp.example"
    entra.append({"id": uid(), "userPrincipalName": upn, "userType": "Guest", "accountEnabled": True,
                  "createdDateTime": iso(ago(400)), "signInActivity": {"lastSignInDateTime": iso(ago(days))}})
    if days > 60:
        bad("HY-05", upn)

# ---- normal things that look bad ----
person("breakglass", seen=300, admin=True)
person("meera.iyer", seen=120)
ad.append(["svc-backup", "svc-backup@corp.local", True, iso(ago(1)), iso(ago(500)), iso(ago(1500))])
day = (NOW - timedelta(days=3)).replace(hour=5, minute=0)      # Friday
quiet = (NOW - timedelta(days=1)).replace(hour=8, minute=0)    # Sunday, no ordinary traffic
for i, u in enumerate(staff[:6]):                              # people who turn on the VPN
    entra_in(u, quiet + timedelta(minutes=i), f"198.51.100.{i + 1}", home[u])
    okta_ev(u, quiet + timedelta(minutes=20 + i), VPN, "Frankfurt")
for i, u in enumerate(staff[10:20]):                           # Monday-morning typos from the office
    t = quiet + timedelta(minutes=60 + 2 * i)
    entra_in(u, t, OFFICE, "Hyderabad", 50126)
    entra_in(u, t + timedelta(minutes=1), OFFICE, "Hyderabad")
for u in staff[10:20]:
    home[u] = "Hyderabad"
entra_in(staff[30], quiet, "198.51.100.231", "Pune")           # mobile network placed in the wrong country
entra_in(staff[30], quiet + timedelta(minutes=50), "198.51.100.232", "Singapore")

# ---- attacks ----
u = staff[40]                                                  # tired of prompts, finally approves
for i in range(8):
    duo_ev(u, quiet + timedelta(minutes=200, seconds=50 * i), "192.0.2.66", "Warsaw", "denied", "no_response" if i % 3 else "user_mistake")
duo_ev(u, quiet + timedelta(minutes=208), "192.0.2.66", "Warsaw")
bad("DT-01", u)
u = staff[41]                                                  # says no every time, in Okta
for i in range(6):
    okta_ev(u, quiet + timedelta(minutes=220, seconds=70 * i), "192.0.2.67", "Warsaw", "user.mfa.okta_verify.deny_push", "FAILURE")
bad("DT-01", u)
for u, a, b in ((staff[50], "Pune", "Sao Paulo"), (staff[51], "Bengaluru", "Warsaw")):   # stolen sessions, seen across platforms
    entra_in(u, quiet + timedelta(minutes=5), f"198.51.100.{staff.index(u) + 1}", a)
    okta_ev(u, quiet + timedelta(minutes=95), "192.0.2.80", b)
    bad("DT-02", u)
for i, u in enumerate(staff[60:82]):                           # spray, one account falls
    entra_in(u, quiet + timedelta(minutes=300, seconds=40 * i), "192.0.2.99", "Sao Paulo", 50126)
entra_in(staff[71], quiet + timedelta(minutes=318), "192.0.2.99", "Sao Paulo")
bad("DT-03", staff[71])
for i, u in enumerate(staff[82:92]):                           # slow spray: one account an hour, stays under the limit
    entra_in(u, quiet - timedelta(hours=i), "192.0.2.120", "Warsaw", 50126)
key.append({"check": "DT-03", "user": None})
for u in (staff[90], staff[91]):
    entra_in(u, quiet + timedelta(minutes=400), "198.51.100.240", home[u], client="IMAP4")
    bad("DT-04", u)
entra_in("svc-reports@corp.example", quiet + timedelta(minutes=410), "198.51.100.241", "Pune")
bad("DT-05", "svc-reports@corp.example")
entra_in("svc-print@corp.example", quiet + timedelta(minutes=411), OFFICE, "Hyderabad", interactive=False)

OUT.mkdir(exist_ok=True)
with (OUT / "ad_users.csv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["SamAccountName", "UserPrincipalName", "Enabled", "LastLogonDate", "PasswordLastSet", "WhenCreated"])
    w.writerows(ad)
for name, data in {"entra_users": {"value": entra}, "entra_mfa": {"value": mfa}, "entra_signins": {"value": signins},
                   "okta_users": okta, "okta_system_log": oktalog, "duo_auth_log": {"response": {"authlogs": duo}},
                   "answer_key": key}.items():
    (OUT / f"{name}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
print(f"{len(ad)} AD, {len(entra)} Entra, {len(okta)} Okta accounts; {len(signins) + len(oktalog) + len(duo)} events; {len(key)} real problems")
