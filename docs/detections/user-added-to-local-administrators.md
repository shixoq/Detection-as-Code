---
rule_id: e5be95ec-cdc5-4280-ab0f-e6f1b00eb097
title: User Added To the Local Administrators Group
attack: [T1098]
status: draft
---

# User Added To the Local Administrators Group

## Hypothesis

An adversary with enough rights creates a local account or takes an existing one and adds it to the Administrators
group, to keep access or to raise privileges. The change is recorded in the Security log.

## Data source

Security Event ID 4732, "A member was added to a security-enabled local group" (auditing of "Security Group Management"
must be enabled, it is on in the lab). Fields used: `TargetSid` (the group) and `MemberSid` (the added account).

The group is matched by its SID, `S-1-5-32-544`, and not by name. The lab Windows is Russian, and the group appears in
the event as "Администраторы"; a rule that looked for "Administrators" would miss it.

## Detection logic

Event 4732 whose `TargetSid` is `S-1-5-32-544`. Rule file:
`rules/sigma/windows/win_security_user_added_to_local_administrators.yml`.

Wazuh: there is no native rule for this detection, on purpose. The built-in rule 60154 ("Administrators Group Changed",
level 12) already fires on the same event. Its definition was read on the manager: it is a child of the rules for
group membership events (60144 and 60145) and matches `win.eventdata.targetSid` against `^S-1-5-32-544$`, that is, by
SID, so it does not depend on the language of the group name (confirmed by the Russian group name in the lab).
Its MITRE tag is T1484 (domain policy modification), which does not describe adding a member to a local group;
this project tags the behavior as T1098.

Known limitations of this first version:

- Any addition is reported, including legitimate ones by administrators. The rule has no context (who made the change,
  whether the account is new).
- A member added to the group through other means that do not produce event 4732 is not covered.
- Domain groups (event 4728) and the Domain Admins group are not covered.

## ATT&CK mapping

Persistence and Privilege Escalation, T1098 Account Manipulation (https://attack.mitre.org/techniques/T1098/).

## How it was reproduced

On the lab VM WS-01 (Windows 10 Pro, Russian), PowerShell as administrator. The accounts use throwaway passwords and
were deleted right after the capture. The group name was taken from its SID.

| Scenario | Account | How it was added |
|---|---|---|
| dev1 | `dacuser1` created with `net user` | `net localgroup <Administrators> ... /add` |
| dev2 | `dacuser2` created with `New-LocalUser` | `Add-LocalGroupMember -SID S-1-5-32-544` |
| dev3 | `dacuser3$` (name with a dollar sign) | `Add-LocalGroupMember` |

Control events (negative samples): a new account is added to the Users group (this happens automatically on every
account creation), a second account to Users explicitly, and one to Performance Log Users.

## Result

Samples: `tests/samples/e5be95ec-cdc5-4280-ab0f-e6f1b00eb097/positive/` (3 files) and `negative/` (3 files), produced
from the lab events by `scripts/wazuh_event_to_sample.py` (domain SIDs replaced with a placeholder).

Alerts that Wazuh produced for these events (observed on 2026-12-01):

| Event | Final alert |
|---|---|
| dev1, dev2, dev3 (Administrators) | rule 60154, level 12, "Administrators Group Changed" |
| new account added to Users (automatic) | rule 60170, level 5, "Users Group Changed" |
| account added to Performance Log Users | rule 60183, level 8, "Performance Log Users Group Changed" |

The built-in rule catches all three scenarios and the controls do not reach it. The value of this detection is the
portable Sigma rule for other SIEMs, not an additional Wazuh alert.

## False positives and exclusions

Not analysed yet. An administrator granting rights on purpose is legitimate and produces the same event. Every
creation of a user also produces an event 4732 for the Users group, which is not matched. Behavior on normal activity
is measured on a baseline in stage 6. No exclusions are defined.

## Analyst actions

Find who made the change (`SubjectUserName`) and whether the added account is new (event 4720 for the same SID shortly
before). Check the logon session of the actor and the process that did it (Sysmon). Confirm the change with the owner
of the host. A new account added to the group by an unexpected actor should be treated as an incident.

## References

- https://attack.mitre.org/techniques/T1098/
