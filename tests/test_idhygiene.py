import json
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from idhygiene import checks, load, respond, suppress
from idhygiene.__main__ import score

ROOT = Path(__file__).resolve().parent.parent
CFG = json.loads((ROOT / "config.json").read_text())
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
HYD, FRA = (17.385, 78.487), (50.110, 8.682)
OFFICE = CFG["trusted_egress_ips"][0]


def ev(minute, user="a@corp.example", kind="signin", result="ok", ip="198.51.100.1", geo=HYD, **kw):
    return {"source": "Okta", "kind": kind, "time": T0 + timedelta(minutes=minute), "user": user, "ip": ip,
            "result": result, "city": "X", "geo": geo, "client": None, "interactive": True, **kw}


def acct(**kw):
    return {"user": "a@corp.example", "platforms": {"AD": True, "Okta": True}, "last_seen": T0, "created": T0,
            "guest": False, "admin": False, "mfa": True, "password_set": T0, "service": False, **kw}


class Hygiene(unittest.TestCase):
    def ids(self, days=1, **kw):
        a = acct(**kw)
        return [(f["check"], f["severity"]) for f in checks.hygiene({a["user"]: a}, T0 + timedelta(days=days), CFG)]

    def test_healthy_account_is_quiet(self):
        self.assertEqual(self.ids(), [])

    def test_leaver_open_in_cloud(self):
        self.assertEqual(self.ids(platforms={"AD": False, "Okta": True}), [("HY-01", "high")])

    def test_leaver_closed_everywhere_is_quiet(self):
        self.assertEqual(self.ids(platforms={"AD": False, "Okta": False}, mfa=False), [])

    def test_dormant_limit(self):
        self.assertEqual(self.ids(days=90), [])
        self.assertEqual(self.ids(days=91), [("HY-02", "medium")])

    def test_admin_without_mfa_is_critical(self):
        self.assertEqual(self.ids(mfa=False, admin=True), [("HY-03", "critical")])


class SignIns(unittest.TestCase):
    def test_push_fatigue(self):
        no = [ev(i, kind="mfa", result="denied") for i in range(5)]
        self.assertEqual(checks.mfa_fatigue(no[:4], CFG, True), [])
        self.assertEqual(checks.mfa_fatigue(no, CFG, True)[0]["severity"], "high")
        self.assertEqual(checks.mfa_fatigue(no + [ev(6, kind="mfa")], CFG, True)[0]["severity"], "critical")

    def test_pushes_spread_over_hours_are_quiet(self):
        self.assertEqual(checks.mfa_fatigue([ev(i * 30, kind="mfa", result="denied") for i in range(8)], CFG, True), [])

    def test_impossible_travel(self):
        self.assertEqual(len(checks.impossible_travel([ev(0), ev(60, geo=FRA)], CFG, True)), 1)
        self.assertEqual(checks.impossible_travel([ev(0), ev(60 * 14, geo=FRA)], CFG, True), [])

    def test_vpn_is_ignored_only_when_tuned(self):
        path = [ev(0), ev(20, ip=OFFICE, geo=FRA)]
        self.assertEqual(len(checks.impossible_travel(path, CFG, False)), 1)
        self.assertEqual(checks.impossible_travel(path, CFG, True), [])

    def test_vpn_does_not_hide_a_real_jump(self):
        path = [ev(0), ev(20, ip=OFFICE, geo=FRA), ev(60, ip="192.0.2.1", geo=FRA)]
        self.assertEqual(len(checks.impossible_travel(path, CFG, True)), 1)

    def test_spray_names_the_account_that_fell(self):
        path = [ev(i, user=f"u{i}", result="bad_password") for i in range(8)] + [ev(9, user="u3")]
        got = checks.password_spray(path, CFG, True)
        self.assertEqual([(f["user"], f["severity"]) for f in got], [("u3", "critical")])

    def test_office_typos_are_quiet_but_office_spray_is_not(self):
        wrong = [ev(i, user=f"u{i}", result="bad_password", ip=OFFICE) for i in range(8)]
        fixed = [ev(i + 1, user=f"u{i}", ip=OFFICE) for i in range(8)]
        both = sorted(wrong + fixed, key=lambda e: e["time"])
        self.assertEqual(checks.password_spray(both, CFG, True), [])
        self.assertEqual(len(checks.password_spray(wrong, CFG, True)), 1)


class Exceptions(unittest.TestCase):
    RULE = {"check": "HY-02", "user": "a@corp.example", "reason": "r", "owner": "o", "expires": "2026-12-31"}
    HIT = checks.finding("HY-02", "t", "medium", "a@corp.example", "e")

    def test_hides_only_its_own_check(self):
        other = {**self.HIT, "check": "HY-01"}
        keep, hidden, _ = suppress.apply([self.HIT, other], [self.RULE], date(2026, 12, 1))
        self.assertEqual((len(hidden), [f["check"] for f in keep]), (1, ["HY-01"]))

    def test_expired_rule_stops_working(self):
        keep, _, expired = suppress.apply([self.HIT], [self.RULE], date(2027, 1, 1))
        self.assertEqual((len(keep), len(expired)), (1, 1))

    def test_owner_is_required(self):
        with self.assertRaises(ValueError):
            suppress.apply([], [{**self.RULE, "owner": ""}], date(2026, 12, 1))


class Response(unittest.TestCase):
    def test_disabling_always_needs_approval(self):
        for check in ("HY-01", "HY-02", "DT-01", "DT-02", "DT-03"):
            for s in respond.plan(checks.finding(check, "t", "critical", "a@corp.example", "e")):
                if s["do"].startswith(("Disable", "Suspend")):
                    self.assertTrue(s["approval"])

    def test_guest_name_is_safe_in_url(self):
        steps = respond.plan(checks.finding("HY-05", "t", "low", "x#ext#@corp.example", "e"))
        self.assertTrue(all("#" not in s["call"] for s in steps if s["call"]))


class WholeRun(unittest.TestCase):
    def test_sample_company(self):
        data, now = ROOT / "sample_data", load.parse_time("2026-12-21T06:00:00Z")
        accounts, events = load.load_accounts(data, CFG), load.load_events(data, CFG)
        truth = json.loads((data / "answer_key.json").read_text())
        rules = json.loads((ROOT / "suppressions.json").read_text())
        before = score(checks.run_all(accounts, events, now, CFG, tuned=False), truth)
        after = score(suppress.apply(checks.run_all(accounts, events, now, CFG), rules, now.date())[0], truth)
        self.assertEqual((before["false"], after["false"]), (20, 1))
        self.assertEqual((before["missed"], after["missed"]), (1, 1))

    def test_ad_and_cloud_names_join(self):
        a = load.load_accounts(ROOT / "sample_data", CFG)["anita.bose@corp.example"]
        self.assertEqual(a["platforms"], {"AD": False, "Entra ID": True, "Okta": True})


if __name__ == "__main__":
    unittest.main()
