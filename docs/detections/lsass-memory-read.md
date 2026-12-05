---
rule_id: 1d2e7d56-3825-4bd3-afb8-5c3b299703b3
title: LSASS Memory Read Access From an Unexpected Process
attack: [T1003.001]
status: draft
---

# LSASS Memory Read Access From an Unexpected Process

## Hypothesis

Credential dumping tools open the LSASS process with the right to read its memory and copy the credentials out of it.
The access is recorded by Sysmon as event 10. System components and the antivirus read LSASS as well, but only a small
and stable set of programs does it, so a read of its memory from any other program stands out.

## Data source

Sysmon Event ID 10 (process access), fields `SourceImage`, `TargetImage` and `GrantedAccess`. This event is **not**
written by the stock SwiftOnSecurity configuration: its `ProcessAccess` block is empty, and an `include` block without
rules logs nothing. The lab configuration was changed to log every access to `lsass.exe` (`infra/sysmon/`), and the
rule depends on that change.

Lab conditions when the events were captured: LSASS is not a protected process (`RunAsPPL` is not set), Defender
real-time protection and tamper protection are on, no attack surface reduction rules are configured.

## Detection logic

The rule matches event 10 when all of these hold:

1. the target is `lsass.exe`;
2. the access mask contains the read-memory right (`PROCESS_VM_READ`, bit `0x10`), tested as "the second hex digit from
   the end is odd" (`0x1410`, `0x1010`, `0x1418`, `0x1FFFFF` match; `0x1000`, `0x1400`, `0x2000`, `0x101000` do not);
3. the source is not one of three known programs, excluded by their **full path** so that a tool that only borrows the
   file name is not excluded: the Microsoft Defender engine (`C:\ProgramData\Microsoft\Windows Defender\...\MsMpEng.exe`),
   `C:\Windows\System32\wbem\WmiPrvSE.exe` and the Wazuh agent (`C:\Program Files (x86)\ossec-agent\wazuh-agent.exe`).

Rule files: `rules/sigma/windows/proc_access_win_lsass_memory_read.yml` and rule 150004 in
`rules/wazuh/dac_windows_host.xml`.

Known limitations of this first version:

- The rule says "an unexpected program reads LSASS", not "this is an attack". Administrative tools match by design.
- Access with the right to duplicate handles (`0x40`) and no read right is not matched. The built-in Wazuh rule 92900
  covers `0x40`, so the two rules complement each other.
- Real dumping tools were **not** run (see below). Masks and call traces they produce are not verified.
- With a protected LSASS (`RunAsPPL`) many tools fail to open the process at all.
- Elasticsearch: the converted query uses a regular expression with `^` and `$`; how Lucene treats the anchors was
  not tested.

## ATT&CK mapping

Credential Access, T1003.001 OS Credential Dumping: LSASS Memory (https://attack.mitre.org/techniques/T1003/001/).

## Baseline of normal access (before writing the rule)

After enabling event 10, 296 events with target `lsass.exe` were collected on WS-01 during normal operation and a few
manual tests:

| Source | Access masks seen | Events |
|---|---|---|
| `svchost.exe` | `0x1000`, `0x2000`, `0x3000`, `0x100000`, `0x101000` | about 190 |
| `WmiPrvSE.exe` | `0x1400`, `0x1000`, `0x1410` | about 67 |
| `MsMpEng.exe` (Defender) | `0x1000`, `0x1400`, `0x101000`, `0x3600`, and with the read bit `0x1410`, `0x1010`, `0x1418` | about 25 |
| `wazuh-agent.exe` | `0x1000`, and with the read bit `0x1410`, `0x1FFFFF` | 3 |
| `CompatTelRunner.exe`, `MicrosoftEdgeUpdate.exe` | `0x1000` | 2 |
| `tasklist.exe` (manual test) | `0x1410`, `0x1FFFFF` | 4 |
| `powershell.exe` (manual test) | `0x1410` | 1 |

Almost all of the volume has no read bit. The sources that do read the memory in normal operation in this lab are
Defender, WMI and the Wazuh agent, which became the three exclusions.

## How it was reproduced

Only reads that do not extract credentials were used for the `dev` set: `tasklist /m /fi "IMAGENAME eq lsass.exe"`
(a built-in administrator command that lists the modules loaded into LSASS) and listing the modules of the LSASS process
from PowerShell. Real credential dumping tools (the Atomic Red Team tests for T1003.001) were not run in the `dev` set: they
create files that contain credentials, and Defender may block them. They belong to the `test` set of the evaluation
stage, where they check whether the rule catches what it was not tuned on.

## Result

Samples: `tests/samples/1d2e7d56-3825-4bd3-afb8-5c3b299703b3/positive/` (3 files) and `negative/` (11 files), produced
from the lab events by `scripts/wazuh_event_to_sample.py`. The negatives include sources that are excluded **and** have
the read bit (Defender, WMI, Wazuh agent) and masks that look like the read masks but have no read bit (`0x101000`).
A script that applies the rule logic to the samples confirmed all 14 (3 match, 11 do not).

Alerts that Wazuh already produces for such events: the built-in rule 92900 (level 12, "Lsass process was accessed by
... with read permissions") matches the access mask with the pattern `(0x1010|0x40)`, a search for a substring.
It excludes sources whose path starts with `C:\Program Files` and `wmiprvse.exe`, but not Defender, which runs from
`C:\ProgramData\...`.

### With rule 150004 deployed (alerts.json, 2026-12-03)

| Source | Access mask | Final alert |
|---|---|---|
| `tasklist.exe` | `0x1410` | 150004, level 10 |
| `tasklist.exe` | `0x1fffff` | 150004, level 10 |
| `powershell.exe` | `0x1410` | 150004, level 10 |
| `svchost.exe` (2 events) | `0x101000` | 92900, level 12 (built-in rule; 150004 does not fire) |
| `MsMpEng.exe` | `0x1010` | 900115, level 5 (third-party rule; 150004 does not fire) |
| `MsMpEng.exe` (2 events) | `0x101000` | 900115, level 5 (150004 does not fire) |

Confirmed from the alerts: the built-in rule 92900 raised a level 12 alert for `svchost.exe` twice, both times with the
mask `0x101000`. That mask has no read bit, but it contains the substring `0x1010`, so the substring match is a false
positive of the built-in rule. Rule 150004 tests the bit and gives no alert for these events.

Defender events ended with the third-party rule 900115 at level 5 instead of 92900. The definition of 900115 on the
manager shows `<if_sid>92900</if_sid>`: it is a child of 92900 and replaces the level 12 alert with level 5 for these
events, which is why the Defender noise of the built-in rule does not reach the analyst in this lab.

After the rule was installed, a Defender quick scan (`Start-MpScan -ScanType QuickScan`) was started to produce more
events. Result: `MsMpEng.exe` with the masks `0x101000` (twice) and `0x1010` ended with rule 900115 (level 5), and
`svchost.exe` with `0x101000` (twice) ended with the built-in rule 92900 (level 12) once more, which makes four
92900 alerts for this service in total. Rule 150004 raised no alert for any of these events. So the Defender
exclusion (the mask `0x1010` has the read bit) and the read bit test (the mask `0x101000` has none) are confirmed on
live events. The exclusions for `WmiPrvSE.exe` and the Wazuh agent were not exercised live: those programs produced no
event after the rule was installed. They are covered by the check against the samples. The three alerts of 150004
above are exactly the reads that were started by hand.

How it was tested: by reading `alerts.json` after repeating the two manual reads on WS-01 (see the write-up of the
encoded PowerShell detection for why `wazuh-logtest` is not used).

## False positives and exclusions

Observed in the lab: Defender, WMI and the Wazuh agent (excluded by path), and administrative commands such as
`tasklist /m` (not excluded: they read LSASS memory in the same way a dumping tool starts, and the rule reports them).
Not observed, from general knowledge: other security and monitoring agents, backup and inventory software. They will
show up in the baseline of stage 6 and are excluded by full path after review.

## Analyst actions

Identify the source process, its path, its signature and its parent. Check whether it was started by an administrator
for a known reason. Look for a dump file written shortly after (Sysmon event 11, a file of unusual size in a temporary
folder) and for the same process touching other sensitive processes. Treat an unknown program that reads LSASS as an
incident until proven otherwise, and isolate the host before changing anything.

## References

- https://attack.mitre.org/techniques/T1003/001/
