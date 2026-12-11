---
rule_id: wazuh-151004
title: Sudoers Configuration Modified
attack: [T1548.003]
status: tested
---

# Sudoers Configuration Modified

This detection uses a native Wazuh rule over auditd events; no Sigma version is included. The rule ID is 151004.

## Hypothesis

An adversary with sufficient access may change `/etc/sudoers` or install a file in `/etc/sudoers.d/` to grant or alter
sudo privileges. Auditd records writes, attribute changes and deletions to these watched paths.

## Data source

Linux auditd records collected from `/var/log/audit/audit.log` by the Wazuh agent. The server has these watches:

```text
-w /etc/sudoers -p wa -k audit-wazuh-w
-w /etc/sudoers.d/ -p wa -k audit-wazuh-w
```

Auditd is also configured to record root commands from interactive users. The existing Wazuh auditd decoder exposes
`audit.file.name`, `audit.success`, `audit.command`, `audit.exe`, and `audit.auid`. Built-in rule 80781 covers watched
file writes and attribute operations; rule 80791 covers deletions.

## Detection logic

Rule 151004 is a child of built-in rules 80781 and 80791. It requires `audit.success=yes` and an exact match for
`/etc/sudoers` or a file beneath `/etc/sudoers.d/`. Failed operations and unrelated paths do not trigger the custom rule.
The alert is level 10 and maps to ATT&CK T1548.003.

Rule file: `rules/wazuh/dac_linux_server.xml`.

## ATT&CK mapping

Privilege Escalation, T1548.003 Sudo and Sudo Caching
(https://attack.mitre.org/techniques/T1548/003/).

## How it was reproduced

On 2026-12-11, as user `server`, a temporary comment-only file was installed under `/etc/sudoers.d/` with root ownership
and mode `0440`. `visudo -cf /etc/sudoers` was run, then the temporary file was removed and validation repeated. The
comment did not grant privileges, and the file was removed at the end. The saved procedure must verify the test file
does not already exist before installing it and must not remove any pre-existing file.

## Result

Auditd events 683 (`lchown`), 684 (`chmod`) and 699 (successful `unlinkat`) were observed. Before rule 151004 was
installed, Wazuh reported 683 and 684 as built-in rule 80781/3 and event 699 as 80791/3. Events 681 and 714 were
unsuccessful `ENOENT` cleanup attempts; 714 produced built-in alert 80782/3 for the watched directory.

Positive fixtures based on the observed manager events are in
`tests/wazuh/sudoers-modification-positive.txt`. Negative fixtures in
`tests/wazuh/sudoers-modification-negative.txt` include the observed unsuccessful cleanup, a synthetic failed operation
against the exact target path (to check `audit.success`), and a synthetic successful operation on a similarly named
path outside the watched sudoers paths.

After installing rule 151004, `wazuh-analysisd -t` returned exit code 0 and the manager was restarted. The corrected
safe test then produced four `151004/10` alerts: three from `install` and one from `rm`, all with `success=yes` and the
exact path `/etc/sudoers.d/dac_audit_test`. `visudo -cf /etc/sudoers` returned `/etc/sudoers: parsed OK` after cleanup.

The live test confirms successful writes, attribute operations and deletion under `/etc/sudoers.d/` are raised to level
10. The unsuccessful and unrelated-path controls were confirmed separately with `wazuh-logtest` and did not trigger
151004. Direct modification of `/etc/sudoers` and an attribute-only live event for that file were not separately tested.

## False positives and exclusions

Legitimate package installation, administrator maintenance, and configuration-management tools can modify sudoers
configuration. The rule reports the change without deciding whether it was authorized. No exclusions are defined; normal
activity will be reviewed during the baseline evaluation in stage 6.

## Analyst actions

Check `audit.auid`, `audit.uid`, command, executable, and the exact file path. Review the sudoers change locally with
`visudo -c` and compare it with the approved configuration. Do not copy sudoers contents into public logs or repository
fixtures. Confirm the change with the system owner and revert unauthorized grants after preserving evidence.

## References

- https://attack.mitre.org/techniques/T1548/003/
- https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
