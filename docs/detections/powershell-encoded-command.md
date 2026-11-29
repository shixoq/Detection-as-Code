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

1. the executable path ends with `\powershell.exe`;
2. the command line contains ` -enc ` or ` -encodedcommand ` (matching is case-insensitive in Sigma).

Rule file: `rules/sigma/windows/proc_creation_win_powershell_encoded_command.yml`.

Known limitations of this first version (written from the `dev` scenarios only):

- PowerShell accepts any unambiguous prefix of `-EncodedCommand`; other prefixes than `-enc` are not matched.
- `pwsh.exe` (PowerShell 7) and renamed copies of `powershell.exe` are not matched.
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

Conversion to Splunk and Elasticsearch works in CI. The native Wazuh rule and its `wazuh-logtest` results are not
written yet.

Alerts that Wazuh already produced for the same events (observed on 2026-11-29, rule definitions not analysed yet):

| Scenario | Sysmon event 1 | Security event 4688 |
|---|---|---|
| dev1 (`-enc`, parent powershell.exe) | rule 92027, level 4, "Powershell process spawned powershell instance" | rule 67027, level 3, "A process was created" |
| dev2 (`-EncodedCommand`, parent cmd.exe) | rule 92032, level 3, "Suspicious Windows cmd shell execution" | rule 67027, level 3 |
| dev3 (`-ExecutionPolicy Bypass`, parent powershell.exe) | rule 92057, level 12, "...executed a base64 encoded command" | rule 67027, level 3 |

So an existing rule recognizes an encoded command in dev3 only. In dev1 and dev2 the alert is raised for another
reason (the parent process), and the Security events get only the generic process creation alert.
Which part of the command line triggers rule 92057 still has to be checked in its definition.

## False positives and exclusions

Not analysed yet. Known legitimate uses from general knowledge, not yet observed in the lab: management and deployment
agents, installers and administrator scripts that pass a script as an encoded command. No exclusions are defined.

## Analyst actions

Decode the Base64 argument (UTF-16LE) and read the script. Check the parent process and the user. Look for network
connections and file or registry changes right after the launch (Sysmon events 3, 11, 13 on the same host).

## References

- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1027/010/
