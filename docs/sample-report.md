# Identity hygiene report: 21 Dec 2026

Checked **113 accounts** and **1080 sign-in and MFA events**. **22 findings** need attention, 3 covered by approved exceptions.

| Severity | Check | Account | What was found | ATT&CK |
|---|---|---|---|---|
| Critical | DT-01 MFA push fatigue | pooja.nair@corp.example | 8 refused pushes from 20 Dec 11:20 UTC, then one approved at 11:28 | T1621 |
| Critical | DT-03 Password spray | zoya.patel@corp.example | 22 accounts tried from one address within 30 minutes; this account was then signed in to | T1110.003 |
| Critical | HY-01 Leaver still active in the cloud | old.admin@corp.example | Disabled in AD but still active in Entra ID, Okta | T1078.004 |
| Critical | HY-03 No MFA registered | kiran.admin@corp.example | Admin account without MFA | T1078.004 |
| High | DT-01 MFA push fatigue | rahul.nair@corp.example | 6 refused pushes from 20 Dec 11:40 UTC, none approved | T1621 |
| High | DT-02 Impossible travel | bhavya.patel@corp.example | Pune to Sao Paulo (13,856 km) in 1.5 h [Entra ID, then Okta] | T1078.004 |
| High | DT-02 Impossible travel | chetan.patel@corp.example | Bengaluru to Warsaw (6,626 km) in 1.5 h [Entra ID, then Okta] | T1078.004 |
| High | DT-02 Impossible travel | farhan.nair@corp.example | Pune to Singapore (3,784 km) in 0.8 h [Entra ID, then Entra ID] | T1078.004 |
| High | DT-05 Interactive sign-in by a service account | svc-reports@corp.example | 1 interactive sign-in(s), last from Pune | T1078.002 |
| High | HY-01 Leaver still active in the cloud | anita.bose@corp.example | Disabled in AD but still active in Entra ID, Okta | T1078.004 |
| High | HY-01 Leaver still active in the cloud | vikram.shetty@corp.example | Disabled in AD but still active in Entra ID, Okta | T1078.004 |
| Medium | DT-04 Legacy sign-in without MFA | sana.khan@corp.example | 1 sign-in(s) using IMAP4 | T1078.004 |
| Medium | DT-04 Legacy sign-in without MFA | tarun.khan@corp.example | 1 sign-in(s) using IMAP4 | T1078.004 |
| Medium | HY-02 Dormant account | dev.kulkarni@corp.example | Last sign-in 130 days ago, still active in AD, Entra ID, Okta | T1078 |
| Medium | HY-02 Dormant account | lab.user2@corp.example | Last sign-in 240 days ago, still active in AD, Entra ID, Okta | T1078 |
| Medium | HY-02 Dormant account | temp.audit@corp.example | Last sign-in 190 days ago, still active in AD, Entra ID, Okta | T1078 |
| Medium | HY-03 No MFA registered | ritu.sen@corp.example | Account has no MFA method | T1078.004 |
| Medium | HY-03 No MFA registered | sam.george@corp.example | Account has no MFA method | T1078.004 |
| Medium | HY-04 Old service account password | svc-print@corp.example | Password is 610 days old | T1078.002 |
| Medium | HY-04 Old service account password | svc-reports@corp.example | Password is 900 days old | T1078.002 |
| Low | HY-05 Stale guest account | partner1_vendor.example#ext#@corp.example | Last sign-in 75 days ago, still active in Entra ID | T1078 |
| Low | HY-05 Stale guest account | partner2_vendor.example#ext#@corp.example | Last sign-in 140 days ago, still active in Entra ID | T1078 |

## Effect of tuning

Measured against the labelled answer key for the synthetic data.

| | Alerts | Real | False alerts | Missed | Precision | Recall |
|---|---|---|---|---|---|---|
| Before tuning | 41 | 21 | 20 | 1 | 51% | 95% |
| After tuning | 22 | 21 | 1 | 1 | 95% | 95% |

## Response plan (critical findings)

Planned only. Nothing has been run.

**pooja.nair@corp.example: MFA push fatigue**

1. Call the user on a known number to confirm the activity
2. Sign the user out of Entra ID  
   `POST https://graph.microsoft.com/v1.0/users/pooja.nair@corp.example/revokeSignInSessions`
3. Clear Okta sessions  
   `DELETE https://{okta_domain}/api/v1/users/pooja.nair@corp.example/sessions`
4. Disable in Entra ID **(needs approval)**  
   `PATCH https://graph.microsoft.com/v1.0/users/pooja.nair@corp.example {"accountEnabled": false}`
5. Suspend in Okta **(needs approval)**  
   `POST https://{okta_domain}/api/v1/users/pooja.nair@corp.example/lifecycle/suspend`
6. Reset the password and check the registered MFA devices

**zoya.patel@corp.example: Password spray**

1. Call the user on a known number to confirm the activity
2. Sign the user out of Entra ID  
   `POST https://graph.microsoft.com/v1.0/users/zoya.patel@corp.example/revokeSignInSessions`
3. Clear Okta sessions  
   `DELETE https://{okta_domain}/api/v1/users/zoya.patel@corp.example/sessions`
4. Disable in Entra ID **(needs approval)**  
   `PATCH https://graph.microsoft.com/v1.0/users/zoya.patel@corp.example {"accountEnabled": false}`
5. Suspend in Okta **(needs approval)**  
   `POST https://{okta_domain}/api/v1/users/zoya.patel@corp.example/lifecycle/suspend`
6. Reset the password and check the registered MFA devices

**old.admin@corp.example: Leaver still active in the cloud**

1. Sign the user out of Entra ID  
   `POST https://graph.microsoft.com/v1.0/users/old.admin@corp.example/revokeSignInSessions`
2. Clear Okta sessions  
   `DELETE https://{okta_domain}/api/v1/users/old.admin@corp.example/sessions`
3. Disable in Entra ID **(needs approval)**  
   `PATCH https://graph.microsoft.com/v1.0/users/old.admin@corp.example {"accountEnabled": false}`
4. Suspend in Okta **(needs approval)**  
   `POST https://{okta_domain}/api/v1/users/old.admin@corp.example/lifecycle/suspend`
5. Fix the leaver process so cloud accounts close with AD

**kiran.admin@corp.example: No MFA registered**

1. Contact the user to register MFA today: this is an admin

## Exceptions

- breakglass@corp.example: HY-02 hidden until 2027-03-31 (Emergency admin account, meant to stay unused; owner IT Security)
- meera.iyer@corp.example: HY-02 hidden until 2027-02-28 (On approved long leave; owner HR)
- svc-backup@corp.example: HY-04 hidden until 2027-01-31 (Password held in a vault, rotation agreed; owner Infrastructure)
- **Expired:** dev.kulkarni@corp.example HY-02 ended 2026-10-31 and is reported again
