# Evaluation results

Rules: commit `9eb4925` (tag `v0.6-tests`). Scenarios were committed before the first run (PR #26).

## Summary

- Attack scenarios with an expected detection: 22 planned, 21 executed, **11 detected, 10 missed**. One (L03) could not be executed.
- Three out-of-scope scenarios (O01-O03): their actions raised no project detection.
- Calm sessions, 2.93 hours: **no project alerts**.
- Outside the calm sessions, Process Explorer caused a large number of false positives of the LSASS rule.

## Detection

A scenario counts as detected if the Sigma rule or the Wazuh rule fired. "-" means the detection has no such form.

| Detection | Scenarios | Sigma | Wazuh (with Suricata) | Missed |
|---|---|---|---|---|
| Encoded PowerShell (T1059.001) | W01, W02 | 0/2 | 0/2 | W01, W02 |
| Whoami (T1033) | W03, W04 | 1/2 | - | W04 |
| Local user ending in $ | W05, W06 | 1/2 | 1/2 | W06 |
| Added to local Administrators | W07, W08 | 2/2 | 2/2 (built-in 60154) | none |
| Suspicious scheduled task | W09, W10 | 1/2 | 1/2 | W10 |
| LSASS memory read access | W11, W12 | 2/2 | 2/2 | none |
| SSH repeated failures | L01, L02 | - | 0/2 | L01, L02 |
| authorized_keys modification | L04 (L03 not executed) | - | 0/1 | L04 |
| sudoers modification | L05, L06 | - | 2/2 | none |
| DNS long hex label | N01, N02 | - | 1/2 | N02 |
| PE download over HTTP | N03, N04 | - | 1/2 | N04 |

## Misses and why

The actions of the missed scenarios left telemetry on the manager, so these are gaps of the rules, not of collection.

| Scenario | What was done | Why nothing fired |
|---|---|---|
| W01 | powershell.exe with `-e` | The rule lists only ` -enc ` and ` -encodedcommand `; PowerShell accepts shorter forms |
| W02 | Renamed copy of powershell.exe | The rule matches the file name in `Image`, not the original file name |
| W04 | Renamed copy of whoami.exe | Same: file name only |
| W06 | Account created, then renamed to end in `$` | The rule reads creation (4720); a rename is a different event |
| W10 | Task running a .ps1 from ProgramData | Neither the listed interpreters nor the listed directories are present |
| L01 | Seven login attempts in one second, key-only server | The server logged `Connection closed by authenticating user`; 151001 counts only the `Connection reset` form |
| L02 | Six attempts, 40 seconds apart | Same log line form; the pace is also below five failures in 120 seconds |
| L04 | `sed -i` on authorized_keys | `sed` writes a temporary file and renames it. In the decoded event `audit.file.name` is the directory `.ssh/`, not the file |
| N02 | Hex data split into two 32-character labels | The rule needs one long label |
| N04 | PE inside a zip archive | The compressed content does not show the PE header |

Notes on the SSH scenarios. They were written as wrong passwords, but the server accepts public keys only
(`passwordauthentication no`), so no password was asked and the attempts failed without a credential. They still are
failed logins of a valid user, which is what the rule is meant to count, and are scored as misses. No successful login
followed, so 151002 was not evaluated. L03 used `ssh-copy-id`, which needs a login that was not possible; no change of
authorized_keys reached the manager, and the scenario is not scored.

## False positives

**Calm sessions** (2.93 hours; 50218 archived events from GW, 5741 from DC-01, 5607 from WS-01, 1984 from
server-linux-1): no project alerts.

**Process Explorer.** It was opened for scenario W12 and left running. `procexp64.exe` from the user's Desktop opened
LSASS with access masks that include memory read, and rule 150004 (and the Sigma form) fired on these events for about
an hour: 4294 alerts from 14:39 UTC on 2026-12-28. The alerts in the windows O01-L06 and O03 come from this
process, not from the scenario actions. It is a legitimate administration tool that the rule does not exclude. The
same behaviour is what made W12 count as detected.

## Limitations

- The scenarios were written by an assistant that had seen the rules; this can shift the results in either direction.
- One run per scenario, in one small lab.
- The calm data was planned as 3 days and shortened to about 3 hours. With no alerts in T hours the 95% upper bound is
  about 3/T alerts per hour, here about one per hour. Daily and weekly activity is not represented. Power cuts split the
  window into three sessions.
- Whoami and the local Administrators rule have no native Wazuh rule of this project; their Sigma form is evaluated on
  archived events (the Administrators change is also covered by built-in rule 60154).
- Linux and network scenarios were evaluated on Wazuh and Suricata alerts only.
- L01 and L02 were started from Kali and the other Linux scenarios locally on the server, which is on another subnet
  than the rest of the lab.

## After fixes

Made on 2026-12-29, after the run above. The numbers above stay as measured.

| Missed scenario | Change | Check |
|---|---|---|
| W01 | PowerShell rules accept `-e`, `-ec` and every prefix of `-EncodedCommand` | Sigma matches the repeated event. In Wazuh the built-in rule 92057 (level 12) raises the alert, so 150001 is not shown |
| W02 | PowerShell rules identify the program by `OriginalFileName` | Sigma and 150001 fired on the repeated action |
| L04 | 151003 looks for the path in every `PATH` record | `wazuh-logtest` on positive and negative samples, and 151003 fired on the repeated `sed -i` |

The repeated actions are the ones the rules were changed for, and the W01 and W02 events are now test samples. This
shows that the fixes work, not how well the rules detect unseen variants. The other misses are left as known
limitations. The calm data was not collected again. The changed PowerShell Sigma rule was re-run over the 543
archived process creations of the calm sessions with no match; the native Wazuh rules were not measured on ordinary
activity after the change.

Note on the first run: only project rules were counted. A scenario scored as missed may still have raised a built-in
Wazuh alert.
