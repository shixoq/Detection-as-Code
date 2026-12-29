---
rule_id: 0095d01a-d4fd-410c-93a9-d83e2577a1fc
title: PowerShell Encoded Command Execution
attack: [T1059.001, T1027.010]
status: draft
---

# PowerShell Encoded Command Execution

## Hypothesis

An adversary runs PowerShell with an encoded command (`-enc`, `-EncodedCommand`) so that the script is hidden in
Base64 and survives quoting problems. The launch is visible in process creation events, because the full command
line, including the encoded argument, is recorded.

## Data source

- Sysmon Event ID 1 (process creation), field `CommandLine`, collected from `Microsoft-Windows-Sysmon/Operational`.
- Security Event ID 4688 also carries the command line (auditing of process creation with command line is enabled
  on the lab VM). The first version of the Sigma rule is tested on Sysmon events only.

## Detection logic

The rule matches a process creation event when both conditions hold:

1. the executable path ends with `\powershell.exe` or the original file name is `PowerShell.EXE` (the native
   Wazuh rule 150001 checks the original file name only);
2. the command line has `-e`, `-ec` or any prefix of `-encodedcommand` from `-en` on, with `-` or `/`,
   ignoring case.

Changed on 2026-12-29, after the stage 6 evaluation: the first version matched only ` -enc ` and
` -encodedcommand ` and only by the path of the executable.

Rule file: `rules/sigma/windows/proc_creation_win_powershell_encoded_command.yml`.

Known limitations:

- Dash characters other than `-` and `/` are not matched.
- `pwsh.exe` (PowerShell 7) is not matched.
- When PowerShell starts PowerShell, the built-in rule 92057 (level 12) takes the event and 150001 is not shown.
- An encoded argument at the very end of the command line without a trailing space is not matched.

## ATT&CK mapping

- Execution, T1059.001 Command and Scripting Interpreter: PowerShell
  (https://attack.mitre.org/techniques/T1059/001/)
- Stealth (TA0005, called Defense Evasion in earlier ATT&CK versions), T1027.010 Obfuscated Files or Information:
  Command Obfuscation (https://attack.mitre.org/techniques/T1027/010/). The tag `attack.stealth` is the one accepted
  by the ATT&CK data in the pinned pySigma (ATT&CK 20.1).

## How it was reproduced

On the lab VM WS-01 (Windows 10 Pro, Sysmon with the SwiftOnSecurity configuration), PowerShell as administrator.
The encoded content is harmless. Three scenarios of the `dev` set:

| Scenario | Command line (shortened) | Decoded content |
|---|---|---|
| dev1 | `powershell.exe -NoProfile -enc <Base64>` | `Write-Output "dac-dev1"` |
| dev2 | `cmd.exe /c "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand <Base64>"` | `Get-Date` |
| dev3 | `powershell.exe -ExecutionPolicy Bypass -NoProfile -EncodedCommand <Base64>` | `Write-Output "dac-dev3"` |

Control commands used for negative samples: an interactive PowerShell window started from Explorer,
`powershell.exe -NoProfile -Command Get-Date`, and `powershell.exe -NoProfile -Command "Get-Process | Select-Object -First 1"`.

## Result

Samples: `tests/samples/0095d01a-d4fd-410c-93a9-d83e2577a1fc/positive/` (3 files) and `negative/` (3 files).
They were produced from the lab events by `scripts/wazuh_event_to_sample.py`, which keeps only the fields used by the
rule and drops identifiers and hashes.

Conversion to Splunk and Elasticsearch works in CI.

Native Wazuh rule: `rules/wazuh/dac_windows_host.xml`, rule 150001, level 8. Unlike the built-in rule 92057 it does not
depend on the parent process, and it matches `-enc` as well as `-encodedcommand`.

### Alerts Wazuh already produced for the same events (before the native rule)

Observed on 2026-11-29. Definitions read from the manager: rule 92057 (level 12) requires a parent process that matches
`powershell.exe` and, after `powershell.exe` in the command line, one of the parameter forms `encodedcommand`, `e`,
`ea`, `ec`, `encodeda`, `encode`, `en`, `enco`. The common form `-enc` is not in that list.

| Scenario | Sysmon event 1 | Security event 4688 |
|---|---|---|
| dev1 (`-enc`, parent powershell.exe) | rule 92027, level 4, "Powershell process spawned powershell instance" | rule 67027, level 3, "A process was created" |
| dev2 (`-EncodedCommand`, parent cmd.exe) | rule 92032, level 3, "Suspicious Windows cmd shell execution" | rule 67027, level 3 |
| dev3 (`-ExecutionPolicy Bypass`, parent powershell.exe) | rule 92057, level 12, "...executed a base64 encoded command" | rule 67027, level 3 |

The built-in rules recognize an encoded command only when the parent is PowerShell and the parameter is written in one
of the listed forms (dev3). In dev1 and dev2 the alert is raised for another reason (the parent process), and the
Security events get only the generic process creation alert.

### With rule 150001 deployed (alerts.json, 2026-11-30)

| Scenario | Parent | Final alert |
|---|---|---|
| dev1 `-enc` | powershell.exe | 150001, level 8 |
| dev2 hidden via cmd | cmd.exe | 150001, level 8 |
| dev3 `-EncodedCommand` | powershell.exe | 92057, level 12 (the conditions of 150001 match as well) |
| interactive window | explorer.exe | 100100, level 3 |
| control `-Command` (2 runs) | powershell.exe | 92027, level 4 (150001 does not fire) |

Observations:

- dev1 and dev2: rule 150001 replaced the weaker alerts 92027 (level 4) and 92032 (level 3).
- dev3: the built-in rule 92057 (level 12) stayed the final alert although 150001 also matches. These three results are
  consistent with "the matching rule with the higher level becomes the alert" and not with "the first or the last
  loaded file wins". This is an inference from three observations, not a confirmed rule of the engine. A different
  case was seen later (LSASS detection): a child rule (`if_sid`) replaced its parent although its level was lower
  (rule 900115 at level 5 over 92900 at level 12), so the level does not decide between a parent and its child.
- The control commands and the interactive window do not trigger 150001.

How it was tested: `wazuh-logtest` could not be used. Through both the command line tool and the API (with
`log_format` set to `eventchannel`) a Windows event is decoded as plain `json` and the Windows rules never see it.
A workaround from the community changes the built-in rule 60000 temporarily; it was not used because a manager restart
during the change would break Windows event analysis on the working manager. The results above come from running the
scenarios on WS-01 and reading `alerts.json`. Anonymized event lines for a future logtest harness are stored in
`tests/wazuh/powershell-encoded-command.jsonl`.

Not covered: Security event 4688. The native rule works on Sysmon event 1 only.

## False positives and exclusions

Not analysed yet. Known legitimate uses from general knowledge, not yet observed in the lab: management and deployment
agents, installers and administrator scripts that pass a script as an encoded command. No encoded launch other than the
test scenarios has been seen in the lab so far; behavior on normal activity is measured on a baseline in stage 6.
No exclusions are defined.

## Analyst actions

Decode the Base64 argument (UTF-16LE) and read the script. Check the parent process and the user. Look for network
connections and file or registry changes right after the launch (Sysmon events 3, 11, 13 on the same host).

## References

- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1027/010/
