# Identity Hygiene Monitor

A Python tool that reads account and sign-in data from **Active Directory, Entra ID, Okta and Duo**, finds risky accounts and suspicious sign-ins, cuts down false alerts, and plans what to do about each one.

My [Active Directory lab](https://github.com/AhmedCyber-01/Enterprise-Windows-Security-IAM-Lab) stops at one domain controller. This project covers what comes next: the same person has accounts on several platforms, and the problems show up in the gaps between them.

> The data here is **synthetic**. The files use the field names of the real exports, but I have not run this against a live company tenant. The response steps are planned, never executed.

## Result on the sample company

113 accounts, 1,080 events, 22 planted problems, plus normal behaviour that looks suspicious.

| | Alerts | Real | False alerts | Missed |
|---|---|---|---|---|
| Plain rules | 41 | 21 | 20 | 1 |
| After tuning | 22 | 21 | **1** | 1 |

The same data was used to tune and to measure, so real-world numbers would be lower. The full report is in [docs/sample-report.md](docs/sample-report.md).

**The tool running on the sample company:**

![Terminal output of a run](docs/screenshots/run.png)

**The report it writes:**

![Findings table from the report](docs/screenshots/report.png)

**All 19 tests passing:**

![Test results](docs/screenshots/tests.png)

## How I run it

It needs Python 3.11 or newer and no extra packages.

```bash
python scripts/make_sample_data.py
python -m idhygiene --now 2026-12-21T06:00:00Z
python -m unittest discover tests
```

The report goes to `output/report.md`, and `output/findings.json` has the same findings for a SOAR tool to read.

## What it checks

| ID | Check | ATT&CK |
|---|---|---|
| HY-01 | Leaver disabled in AD but still active in Entra ID or Okta | T1078.004 |
| HY-02 | Dormant account (90 days) | T1078 |
| HY-03 | No MFA registered, critical for admins | T1078.004 |
| HY-04 | Service account password older than a year | T1078.002 |
| HY-05 | Stale guest account (60 days) | T1078 |
| DT-01 | MFA push fatigue: 5 refused pushes in 10 minutes | T1621 |
| DT-02 | Impossible travel, compared **across** Entra ID and Okta | T1078.004 |
| DT-03 | Password spray: 8 accounts from one address in 30 minutes | T1110.003 |
| DT-04 | Legacy mail sign-in, which cannot do MFA | T1078.004 |
| DT-05 | A person signing in as a service account | T1078.002 |

## How false alerts are cut

1. **Known VPN exits don't count as travel.** A VPN makes everyone appear in its city. The tool skips those sign-ins and compares the ones on either side, so a real jump is still caught.
2. **Office typos aren't a spray.** A wrong password followed by a good one within 10 minutes, from the office, is ignored. A spray from the office is still reported.
3. **Exceptions need a reason, an owner and an end date.** An exception hides one check for one account, and the finding comes back when it expires.

## What it misses

- **Slow sprays.** One account per hour stays under the limit. The sample data includes one, and the tool misses it.
- **Wrong IP locations.** A mobile network placed in the wrong country still raises one false alert.
- **An attacker on the company VPN** would not trigger impossible travel.
- **Duo has no coordinates** in its log, so it is used for push fatigue only.

## Using real exports

The tool reads these files from one folder, passed with `--data <folder>`. Missing files are skipped. Real exports hold personal data, so `.gitignore` keeps a `real_data/` folder out of this repo.

| File | Source |
|---|---|
| `ad_users.csv` | the PowerShell below |
| `entra_users.json` | Graph `GET /users` with `$select=userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity` |
| `entra_mfa.json` | Graph `GET /reports/authenticationMethods/userRegistrationDetails` |
| `entra_signins.json` | Graph `GET /auditLogs/signIns` |
| `okta_users.json` | Okta `GET /api/v1/users` |
| `okta_system_log.json` | Okta `GET /api/v1/logs` |
| `duo_auth_log.json` | Duo `GET /admin/v2/logs/authentication` |

These APIs return results in pages, so the pages have to be joined into one file first. Entra sign-in logs and last sign-in dates need a P1 or P2 licence.

```powershell
$iso = { param($d) if ($d) { $d.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } }
Get-ADUser -Filter * -Properties LastLogonDate, PasswordLastSet, WhenCreated |
  Select-Object SamAccountName, UserPrincipalName, Enabled,
    @{n="LastLogonDate";e={& $iso $_.LastLogonDate}},
    @{n="PasswordLastSet";e={& $iso $_.PasswordLastSet}},
    @{n="WhenCreated";e={& $iso $_.WhenCreated}} |
  Export-Csv ad_users.csv -NoTypeInformation -Encoding UTF8
```

The domain mapping, office and VPN addresses are set in `config.json`.

## Files

| | |
|---|---|
| `idhygiene/load.py` | reads the exports and joins accounts by sign-in name |
| `idhygiene/checks.py` | the ten checks |
| `idhygiene/suppress.py` | exceptions with end dates |
| `idhygiene/respond.py` | response plans, with approval needed before disabling anyone |
| `scripts/make_sample_data.py` | builds the synthetic company |
| `tests/` | automated tests |
