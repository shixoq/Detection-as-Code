---
rule_id: wazuh-151001
title: SSH Repeated Failed Authentication Followed by Successful Login
attack: [T1110, T1078]
status: tested
---

# SSH Repeated Failed Authentication Followed by Successful Login

This detection has no Sigma rule on purpose (see "Detection logic"), so its identifiers are the native Wazuh rule IDs
151001 and 151002.

## Hypothesis

An attacker who knows or guesses a valid user name tries to log in over SSH again and again, for example with stolen or
guessed keys, or checks which accounts accept a method. On a server that accepts public keys only, each failed attempt
ends with the same line in the journal, and the attacker leaves a series of them from one address in a short time.
A successful login from that address shortly afterwards is stronger evidence than either the failure series or the
success alone.

## Data source

The systemd journal of the server, collected by the Wazuh agent (`localfile` with the `journald` format, filter for
`ssh.service`). OpenSSH 10 writes the events as the process `sshd-session`; the Wazuh decoder `sshd` handles it and
extracts the source address (`srcip`), the port and the user name.

## Detection logic

The built-in rule 5762 (level 4, "sshd: connection reset") fires for each line `Connection reset by authenticating
user <name> <address> port <port> [preauth]`. Rule 151001 fires when five alerts of 5762 come from the same source
address within 120 seconds, with level 10, and it is silent for 300 seconds after that to avoid a flood
(`frequency`, `timeframe`, `same_srcip` and `ignore` of the rule syntax).

The built-in rule 5715 (level 3, "sshd: authentication success") fires for an `Accepted ...` line. Rule 151002 is a
child of that success rule and requires an earlier 151001 alert from the same source address within 300 seconds. Its
level is 12 and it is silent for 300 seconds after firing. The `frequency="2"` value means one earlier 151001 event plus
the current successful-login event.

Rule file: `rules/wazuh/dac_linux_server.xml`.

Why there is no Sigma rule: counting events per source address needs a field with the address. The Sigma version of
this detection would be a correlation rule that groups by that field, and the text log of `sshd` has no such field
until a parser extracts it, which Wazuh does and plain Sigma matching on raw text does not.

Relation to the built-in rules:

- 5710 (level 5) and 5712 (level 10) already cover attempts with user names that do not exist: 5710 for each attempt and
  5712 as the brute force alert (observed on five attempts).
- 5762 (level 4) covers a valid user, but only one alert per attempt without a summary. This is the gap of this rule.
- 5715 (level 3) covers a successful SSH authentication. Rule 151002 adds context only when the same source recently
  produced the repeated-failure alert; an ordinary successful login remains 5715.

Known limitations of this first version:

- Only the form "Connection reset by authenticating user ... [preauth]" is counted. Other failure forms of `sshd`
  (for example a disconnect after too many authentication failures) are not part of the rule; they were not seen in the
  lab scenarios.
- Attempts spread over many source addresses (a distributed attack) or slower than five in two minutes are not matched.
- Rule 151002 does not require the successful user name to equal the failed user name. It correlates on source address,
  because the source may try several account names and the combination is still worth investigating.
- fail2ban bans an address that is not in its ignore list after five failures, so a real attacker is blocked at about
  the same time as the rule fires. The rule is useful for the record and for addresses that fail2ban ignores.

## ATT&CK mapping

Credential Access, T1110 Brute Force (https://attack.mitre.org/techniques/T1110/); Multiple tactics, T1078 Valid
Accounts (https://attack.mitre.org/techniques/T1078/).

## How it was reproduced

From the main PC over Tailscale to the server, five attempts per series, public key authentication only:

| Scenario | Attempt | Journal line | Observed Wazuh alert |
|---|---|---|---|
| dev1 | valid user, no key offered | `Connection reset by authenticating user server ... [preauth]` | 5762, level 4, each |
| dev2 | valid user, password method only (the server does not accept passwords) | the same line | 5762, level 4, each |
| dev3 | `root` (login is forbidden by `PermitRootLogin no`) | `Connection reset by authenticating user root ... [preauth]` | 5762, level 4, each |
| dev4 | five failures followed by a successful key login from the same source | five reset lines, then `Accepted publickey ...` | 151001, then 151002 |
| control | login by key | `Accepted publickey for server ...` | 5715, level 3 |
| control | five attempts with user names that do not exist | `Invalid user ...` | 5710 (level 5) and one 5712 (level 10) |

## Result

Alerts before the native rule (observed on 2026-12-07): see the table above. Each series of five failed attempts for a
valid user produced five separate alerts of level 4 and no summary alert.

### Earlier result with rule 151001 only (alerts.json)

| Series | Attempts (valid user, no key, one source address) | Alerts |
|---|---|---|
| A, control | 3 | three alerts 5762, level 4; no alert of 151001 |
| B | 5 within the same second | four alerts 5762, level 4, and **151001, level 10** |

The rule fired on the fifth failed attempt, and its alert replaced the level 4 alert of that fifth event (four 5762
alerts plus one 151001 for five attempts). So the threshold of `frequency="5"` is reached by the fifth event, without a
shift by one. The three attempts of the control series, three minutes earlier, did not reach it. The scenarios with the
password-only method and with `root` were not repeated with the native rule deployed: after a firing the rule is
silent for 300 seconds, and the journal lines of those scenarios are identical to the ones of series A and B.

The main PC was added to the ignore list of fail2ban before these runs (otherwise fail2ban bans the address after five
failures).

### With the success correlation deployed (alerts.json, 2026-12-10)

The manager accepted the updated XML (`wazuh-analysisd -t` returned exit code 0), and the source address was not in the
fail2ban ban list before or after the run. The following sequences were generated from the main PC over Tailscale and
read from `alerts.json`; the real lab address is intentionally omitted here.

| Series | Activity | Observed alerts |
|---|---|---|
| A, control | one successful key login without preceding failures | `5715/3` |
| B, negative control | three failed attempts, then a successful key login from the same source | three `5762/4`, then `5715/3`; no `151001` or `151002` |
| C, positive | five failed attempts, then a successful key login from the same source | four `5762/4`, then `151001/10`; the success produced `151002/12` |

The fifth failed event was represented by `151001` rather than an additional `5762`, as in the first live test. The
successful login followed 22 seconds later and was raised as `151002`, confirming the 300-second correlation window and
the `same_srcip` condition. The live sequence matches the intended behavior: a short failure series alone is reported at
`151001`, while a subsequent successful login from that source is escalated to `151002`.

The positive synthetic sequence was also run through `wazuh-logtest`. Its output shows `151001` on the fifth reset and
`151002` on the following `Accepted publickey` event. The input sequences are kept in
`tests/wazuh/ssh-repeated-failed-logins-positive.txt` and
`tests/wazuh/ssh-repeated-failed-logins-negative.txt`; the local output was used for verification and is not committed.

## False positives and exclusions

Known false positives are a monitoring or inventory system that opens SSH connections and closes them without logging
in, followed by a legitimate administrator login, and a misconfigured automation with a wrong key followed by a
successful retry. The source address, target user and actor must be checked before treating the correlation as an
intrusion. No exclusions are defined; behavior on normal activity is measured on a baseline in stage 6.

## Analyst actions

Check the source address and whether it belongs to a known administrator or tool. Read the journal around the series for
the user names tried, the successful user and the authentication method. Look at what fail2ban did with the address. If
the source is unknown, block it at the firewall, review the authorized keys of the successful user and rotate them if
there is any doubt.

## References

- https://attack.mitre.org/techniques/T1110/
