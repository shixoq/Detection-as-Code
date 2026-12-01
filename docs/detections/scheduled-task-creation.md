---
rule_id: 524bf0a2-2262-460d-bfac-bef85ae50895
title: Scheduled Task Created With a Script Interpreter or a Public Folder Binary
attack: [T1053.005]
status: draft
---

# Scheduled Task Created With a Script Interpreter or a Public Folder Binary

## Hypothesis

An adversary creates a scheduled task to keep access or to run code at a chosen time (at logon, at startup, on a
timer). A task can run as SYSTEM, so the technique also gives higher privileges. Creating a task is common and
legitimate, so the signal is in what the task runs: a command interpreter or script host, or a program from a folder
that every user can write to.

## Data source

Security Event ID 4698, "A scheduled task was created" (auditing of "Other Object Access Events" must be enabled; it is
off by default). The event carries the task name, the creator and the full task XML with the action, trigger and
account.

Why not Sysmon: a Sysmon process creation event for `schtasks.exe` exists only when the task is created with that
program. In the lab, a task created with the PowerShell cmdlet `Register-ScheduledTask` (scenario dev2) produced event
4698 and no `schtasks.exe` event at all.

## Detection logic

The rule matches event 4698 when the task XML contains either of:

1. a command that ends with `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe` or
   `rundll32.exe` (the text before `</Command>`);
2. a path through `\Users\Public\` or `\Windows\Temp\`.

Rule files: `rules/sigma/windows/win_security_scheduled_task_suspicious_action.yml` and, for Wazuh, rule 150002 in
`rules/wazuh/dac_windows_host.xml`.

Data notes from the lab events:

- Wazuh stores the task XML HTML-escaped (`&lt;Command&gt;`) and backslashes in paths can be doubled. The Sigma rule
  is written for the original XML; the native rule uses patterns that tolerate both forms.
- Rule 150002 is a child of the built-in rule 60228 ("A scheduled task was created", level 4), which fires on every
  task creation.

Known limitations of this first version (written from the `dev` scenarios only):

- The Sigma version does not match a command written in quotes (`"C:\...\cmd.exe"</Command>`); the Wazuh version
  allows a few extra characters and does.
- Only two writable folders are listed. `AppData` and `ProgramData` are left out because updaters of legitimate
  software run from there.
- A task that runs a dropped script through an unlisted host, or that starts a program from another writable folder, is
  not matched.
- Tasks created from a Sysmon-only view (without the Security log) are not covered.

## ATT&CK mapping

Execution, Persistence and Privilege Escalation, T1053.005 Scheduled Task/Job: Scheduled Task
(https://attack.mitre.org/techniques/T1053/005/).

## How it was reproduced

On the lab VM WS-01 (Windows 10 Pro), PowerShell as administrator. The tasks run nothing harmful, their triggers do
not fire before a logon or a reboot, and they were deleted right after the capture.

| Scenario | How the task was created | Action | Account | Trigger |
|---|---|---|---|---|
| dev1 | `schtasks /create` | `cmd.exe /c echo ...` | administrator | at logon |
| dev2 | `Register-ScheduledTask` (no `schtasks.exe`) | hidden `powershell.exe` | SYSTEM | at startup |
| dev3 | `schtasks /create` | `C:\Users\Public\dac-dev3.exe` | SYSTEM | at logon |
| benign 1 | `schtasks /create` | `C:\Windows\System32\defrag.exe C: /O` | administrator | daily |
| benign 2 | `Register-ScheduledTask` | `C:\Windows\System32\ipconfig.exe /flushdns` | SYSTEM | daily |

## Result

Samples: `tests/samples/524bf0a2-2262-460d-bfac-bef85ae50895/positive/` (3 files) and `negative/` (2 files), produced
from the lab events by `scripts/wazuh_event_to_sample.py`. Event lines for a future log test harness are stored in
`tests/wazuh/scheduled-task-creation.jsonl`.

Alerts that Wazuh already produced (observed on 2026-11-30): rule 60228, level 4, "A scheduled task was created" on all
five tasks, including the benign ones; and the generic rule 100100, level 3, on every `schtasks.exe` process creation.
There is no built-in rule that separates a suspicious task from an ordinary one.

### With rule 150002 deployed (alerts.json, 2026-11-30)

| Scenario | Action | Final alert |
|---|---|---|
| dev1 | `cmd.exe` | 150002, level 8 |
| dev2 | hidden `powershell.exe`, created without `schtasks.exe` | 150002, level 8 |
| dev3 | `C:\Users\Public\dac-dev3.exe` | 150002, level 8 |
| benign 1 | `defrag.exe`, daily | 60228, level 4 (150002 does not fire) |
| benign 2 | `ipconfig.exe`, daily, SYSTEM | 60228, level 4 (150002 does not fire) |

All five results match the prediction made before the run: the three dev tasks raise the native alert and replace the
generic level 4 alert, and the two ordinary tasks stay at the generic alert. The same tasks before the rule was
deployed (07:49-07:51 on the same day) all ended with 60228, level 4. The pattern that tolerates HTML-escaped XML and
doubled backslashes worked on the real events.

How it was tested: as for the first detection, by running the scenarios on WS-01 and reading `alerts.json`, because
`wazuh-logtest` cannot feed Windows events to the Windows rules (see the write-up of the encoded PowerShell detection).
The tasks were deleted after each run.

Not tested: quoted command paths, other creation methods (XML import, COM, tasks created by a non-administrator),
tasks that run a script through a host that is not in the list.

## False positives and exclusions

Not analysed yet. From general knowledge, not yet observed in the lab: installers and updaters that register a task
starting a script, and administrator maintenance scripts. The benign scenarios (system utilities) are not matched by
design. Behavior on normal activity is measured on a baseline in stage 6. No exclusions are defined.

## Analyst actions

Read the task XML: the action and its arguments, the account (SYSTEM or a user), the trigger and the author. Find the
process that created the task (the client process ID in the event) and what started it. Check whether the file the
task runs exists and where it came from. Query the task with `schtasks /query /tn <name> /xml` and delete it only after
the evidence is saved.

## References

- https://attack.mitre.org/techniques/T1053/005/
