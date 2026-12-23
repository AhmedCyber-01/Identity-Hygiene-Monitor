"""Plan the response to each finding. Plans only: nothing in this project calls these APIs.

approval=True marks steps that can lock a person out or break a service, so a human decides first.
"""
from urllib.parse import quote

GRAPH, OKTA = "https://graph.microsoft.com/v1.0", "https://{okta_domain}/api/v1"


def _revoke(u):
    u = quote(u, safe="@")  # guest names contain #, which would cut the URL short
    return [{"do": "Sign the user out of Entra ID", "call": f"POST {GRAPH}/users/{u}/revokeSignInSessions", "approval": False},
            {"do": "Clear Okta sessions", "call": f"DELETE {OKTA}/users/{u}/sessions", "approval": False}]


def _disable(u):
    u = quote(u, safe="@")
    return [{"do": "Disable in Entra ID", "call": f"PATCH {GRAPH}/users/{u} {{\"accountEnabled\": false}}", "approval": True},
            {"do": "Suspend in Okta", "call": f"POST {OKTA}/users/{u}/lifecycle/suspend", "approval": True}]


def _ask(text):
    return [{"do": text, "call": None, "approval": False}]


def plan(f):
    u, check = f["user"], f["check"]
    if check == "HY-01":
        return _revoke(u) + _disable(u) + _ask("Fix the leaver process so cloud accounts close with AD")
    if check in ("HY-02", "HY-05"):
        return _ask("Ask the manager or sponsor if the account is still needed") + _disable(u)
    if check == "HY-03":
        return _ask("Contact the user to register MFA" + (" today: this is an admin" if f["severity"] == "critical" else ""))
    if check == "HY-04":
        return _ask("Agree a rotation date with the service owner, then rotate the password")
    if check == "DT-03" and u is None:
        return _ask(f"Block {f['ip']} and watch the targeted accounts")
    if check == "DT-04":
        return _ask("Move the user to a modern mail app, then block legacy sign-in with Conditional Access")
    if check == "DT-05":
        return _ask("Find out who used the account, then block interactive sign-in for it")
    steps = _ask("Call the user on a known number to confirm the activity") + _revoke(u)
    if f["severity"] == "critical":
        steps += _disable(u)
    return steps + _ask("Reset the password and check the registered MFA devices")
