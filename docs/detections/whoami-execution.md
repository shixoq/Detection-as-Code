---
rule_id: 883bfa0f-daf7-4c0c-a772-94981ff1f3d4
title: Whoami Execution
attack: [T1033]
status: draft
---

# Whoami Execution

This is a learning rule used to build and test the CI pipeline. It is not one of the project's final detections.

## Hypothesis

After gaining a foothold, an adversary often checks which account they are running as. The built-in `whoami.exe`
does this in one command, and every process start is recorded by Sysmon.

## Data source

Sysmon Event ID 1 (process creation) on Windows, field `Image`. Requires Sysmon with process creation logging enabled.

## Detection logic

The rule matches process creation events where the executable path ends with `\whoami.exe`.
Only the image path is matched, so a file that merely has "whoami" in an argument does not trigger it.
Rule file: `rules/sigma/windows/proc_creation_win_whoami_exec.yml`.

Known limitation: a renamed copy of the binary is not matched, because the rule does not use `OriginalFileName`.

## ATT&CK mapping

Discovery, T1033 System Owner/User Discovery: https://attack.mitre.org/techniques/T1033/

## How it was reproduced

Not yet reproduced in the lab. The samples are synthetic and written by hand.

## Result

Samples: `tests/samples/883bfa0f-daf7-4c0c-a772-94981ff1f3d4/positive/` (matches) and `negative/` (must not match).
Real lab reproduction and a Wazuh alert will be added when the Windows detections are built.

## False positives and exclusions

Administrators, support staff, installers and scripts run `whoami` legitimately. The level is `low` for this reason.
No exclusions are defined yet.

## Analyst actions

Check the parent process and the user. A single event is weak evidence on its own, so look for other discovery
commands from the same parent in the same time window.

## References

- https://attack.mitre.org/techniques/T1033/
