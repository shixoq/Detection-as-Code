---
rule_id: 78ea47dd-8677-457b-a4b6-9acb943fb793
title: Local User Account Created With a Dollar Sign Name
attack: [T1136.001]
status: draft
---

# Local User Account Created With a Dollar Sign Name

## Hypothesis

An adversary who creates a local account to keep access may give it a name that ends with a dollar sign. That ending is
the naming convention of computer accounts, and it can make the account look like one. Ordinary local user accounts are
rarely named this way, so the pattern separates a suspicious creation from the many ordinary ones.

## Data source

Security Event ID 4720, "A user account was created" (auditing of "User Account Management" must be enabled, it is on in
the lab). Field used: `SamAccountName`. Computer accounts are created with a different event (4741), so event 4720
with such a name is a user account.

## Detection logic

Event 4720 whose `SamAccountName` ends with `$`. Rule files:
`rules/sigma/windows/win_security_local_user_created_dollar_name.yml` and rule 150003 in
`rules/wazuh/dac_windows_host.xml`. The Wazuh rule is a child of the built-in rule 60109 ("User account enabled or
created", level 8) and is limited to event 4720, because 60109 also covers event 4722 (account enabled).

Known limitations of this first version:

- Only the dollar sign convention is checked. A hidden account with an ordinary name is not matched.
- It is a naming heuristic: it says nothing about the rights of the account. The detection of an account that is added
  to the Administrators group is a separate rule.
- The rule has three positive scenarios in the lab (two creation methods and a mixed-case name), all with the same
  trailing dollar sign.

## ATT&CK mapping

Persistence, T1136.001 Create Account: Local Account (https://attack.mitre.org/techniques/T1136/001/).

## How it was reproduced

On the lab VM WS-01 (Windows 10 Pro), PowerShell as administrator. The accounts use throwaway passwords and were
deleted right after the capture.

| Scenario | Account | How it was created |
|---|---|---|
| dev1 | `dacuser3$` | `net user dacuser3$ <password> /add` |
| dev2 | `dachidden1$` | `net user`, second run with the native rule deployed |
| dev3 | `dachidden2$` | `New-LocalUser`, second run |
| dev4 | `DacHidden3$` (mixed case) | `net user`, second run |
| controls | `dacuser1`, `dacuser2`, `dacbenign1`, `dacbenign2`, `dacplain1` | `net user` and `New-LocalUser`, ordinary names |

## Result

Samples: `tests/samples/78ea47dd-8677-457b-a4b6-9acb943fb793/positive/` (3 files: `net user`, `New-LocalUser`, mixed
case) and `negative/` (5 files: ordinary account names created with `net user` and `New-LocalUser`), produced from the
lab events by `scripts/wazuh_event_to_sample.py`.

Alerts that Wazuh already produced (observed on 2026-12-01): rule 60109, level 8, "User account enabled or created" on
all five creations, including the one with a dollar sign. Nothing distinguishes it from the others.

### With rule 150003 deployed (alerts.json, 2026-12-01)

| Account | Created with | Final alert |
|---|---|---|
| `dachidden1$` | `net user` | 150003, level 10 |
| `dachidden2$` | `New-LocalUser` | 150003, level 10 |
| `DacHidden3$` | `net user`, mixed case | 150003, level 10 |
| `dacplain1` (control) | `net user` | 60109, level 8 (150003 does not fire) |

The three hidden names raise the native alert for both creation methods and regardless of case, and the ordinary
account keeps the generic alert. This matches the prediction made before the run. The first scenario (`dacuser3$`,
captured before the rule was deployed) ended with 60109, level 8, like the ordinary accounts.

How it was tested: by running the scenarios on WS-01 and reading `alerts.json` (see the write-up of the encoded
PowerShell detection for why `wazuh-logtest` is not used).

Built-in rule definitions read on the manager: 60109 is a child of 60103, matches event IDs 624, 626, 4720 and 4722,
and carries the MITRE tag T1098. Rule 150003 is limited to event 4720 for that reason.

## False positives and exclusions

Not analysed yet. From general knowledge, not yet observed in the lab: legacy software or scripts that create service
accounts with a trailing dollar sign. No exclusions are defined; behavior on normal activity is measured on a baseline
in stage 6.

## Analyst actions

Check who created the account (`SubjectUserName`) and from which process (Sysmon, `net.exe` or PowerShell). Look for
the same SID in an event 4732 (added to a group), above all to the Administrators group. List the account properties
and its last logon, and disable it after the evidence is saved.

## References

- https://attack.mitre.org/techniques/T1136/001/
