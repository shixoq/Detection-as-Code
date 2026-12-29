---
rule_id: wazuh-151003
title: SSH Authorized Keys File Modified
attack: [T1098.004]
status: tested
---

# SSH Authorized Keys File Modified

This first iteration uses a native Wazuh rule against the auditd key and decoded file path. Its rule ID is 151003; no
Sigma version is included.

## Hypothesis

An adversary who can write to the server account's `authorized_keys` file can add a public key and retain SSH access
without changing the account password. A write to this file, or a change to its attributes, is recorded by auditd.

## Data source

Linux auditd, collected from `/var/log/audit/audit.log` by the Wazuh agent. The server already has this audit watch:

```text
-w /home/server/.ssh/authorized_keys -p wa -k audit-wazuh-w
```

The `w` permission records writes and `a` records attribute changes. Wazuh's auditd decoder extracts the event key and
file path. Built-in rule 80781 identifies write access to a watched file; rule 80787 identifies an attribute change to
a watched file.

## Detection logic

Rule 151003 is a child of built-in rules 80781 and 80787. It raises the alert level to 10 only when a `PATH` record
of the event names `/home/server/.ssh/authorized_keys`. Other files watched with the same audit key do not match
this rule.

Changed on 2026-12-29, after the stage 6 evaluation: the first version compared the decoded `audit.file.name`,
which for a rename (`sed -i`, many editors) holds the directory, so such changes were missed.

Rule file: `rules/wazuh/dac_linux_server.xml`.

## ATT&CK mapping

Persistence, T1098.004 SSH Authorized Keys
(https://attack.mitre.org/techniques/T1098/004/).

## How it was reproduced

On 2026-12-10, a temporary comment line was appended to the existing file and `truncate` was then run with the
pre-test byte size. The test did not add, remove, or expose a public key. The test ran as `server` and produced audit
events for both the append and the restoration operation.

## Result

Before rule 151003 was installed, audit events 1048 and 1049 reached the manager from agent `server-linux-1` as built-in
alerts 80781/3. The first event was an append opened by `bash`; the second was the restore operation by `truncate`.

After installing the rule, `wazuh-analysisd -t` returned exit code 0 and the manager was restarted. Repeating the same
safe test produced `151003/10` for both the append and the `truncate` operation:

| Manager time (2026-12-10) | Command | Alert |
|---|---|---|
| 15:11:22.982 UTC | `bash` | `151003/10` |
| 15:11:23.025 UTC | `truncate` | `151003/10` |

`wazuh-logtest` also returned `151003/10` for the positive fixture. For the synthetic negative fixture, where the path
is `/home/server/.ssh/authorized_keys.backup`, it returned only the built-in `80781/3`; rule 151003 did not match.
The positive fixtures contain the observed audit events in
`tests/wazuh/authorized-keys-modification-positive.txt`; the negative path control is in
`tests/wazuh/authorized-keys-modification-negative.txt`. The raw command outputs used during validation are local and
are not committed. The live test exercised write access (`80781`); the attribute-only branch (`80787`) was not separately
reproduced.

## False positives and exclusions

Legitimate administrators, configuration-management tools, or key-rotation automation can update this file. The rule
does not distinguish authorized key management from an unauthorized change. No exclusions are defined; normal activity
will be reviewed during the baseline evaluation in stage 6.

## Analyst actions

Check the audit `auid`, `uid`, command and executable, and correlate the event time with SSH logins and administrative
activity. Review the file locally to identify the added or removed key; do not copy private keys or publish the contents
of `authorized_keys`. Confirm the change with the system owner and remove an unauthorized public key after preserving
the evidence.

## References

- https://attack.mitre.org/techniques/T1098/004/
- https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
