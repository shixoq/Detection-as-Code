---
rule_id: wazuh-151001
title: SSH Repeated Failed Authentication of a Valid User From One Source Address
attack: [T1110]
status: draft
---

# SSH Repeated Failed Authentication of a Valid User From One Source Address

This detection has no Sigma rule on purpose (see "Detection logic"), so its identifier is the native Wazuh rule ID.

## Hypothesis

An attacker who knows or guesses a valid user name tries to log in over SSH again and again, for example with stolen or
guessed keys, or checks which accounts accept a method. On a server that accepts public keys only, each failed attempt
ends with the same line in the journal, and the attacker leaves a series of them from one address in a short time.

## Data source

The systemd journal of the server, collected by the Wazuh agent (`localfile` with the `journald` format, filter for
`ssh.service`). OpenSSH 10 writes the events as the process `sshd-session`; the Wazuh decoder `sshd` handles it and
extracts the source address (`srcip`), the port and the user name.

## Detection logic

The built-in rule 5762 (level 4, "sshd: connection reset") fires for each line `Connection reset by authenticating
user <name> <address> port <port> [preauth]`. Rule 151001 fires when five alerts of 5762 come from the same source
address within 120 seconds, with level 10, and it is silent for 300 seconds after that to avoid a flood
(`frequency`, `timeframe`, `same_srcip` and `ignore` of the rule syntax).

Rule file: `rules/wazuh/dac_linux_server.xml`.

Why there is no Sigma rule: counting events per source address needs a field with the address. The Sigma version of
this detection would be a correlation rule that groups by that field, and the text log of `sshd` has no such field
until a parser extracts it, which Wazuh does and plain Sigma matching on raw text does not.

Relation to the built-in rules:

- 5710 (level 5) and 5712 (level 10) already cover attempts with user names that do not exist: 5710 for each attempt and
  5712 as the brute force alert (observed on five attempts).
- 5762 (level 4) covers a valid user, but only one alert per attempt without a summary. This is the gap of this rule.

Known limitations of this first version:

- Only the form "Connection reset by authenticating user ... [preauth]" is counted. Other failure forms of `sshd`
  (for example a disconnect after too many authentication failures) are not part of the rule; they were not seen in the
  lab scenarios.
- Attempts spread over many source addresses (a distributed attack) or slower than five in two minutes are not matched.
- fail2ban bans an address that is not in its ignore list after five failures, so a real attacker is blocked at about
  the same time as the rule fires. The rule is useful for the record and for addresses that fail2ban ignores.

## ATT&CK mapping

Credential Access, T1110 Brute Force (https://attack.mitre.org/techniques/T1110/).

## How it was reproduced

From the main PC over Tailscale to the server, five attempts per series, public key authentication only:

| Scenario | Attempt | Journal line | Alert before the new rule |
|---|---|---|---|
| dev1 | valid user, no key offered | `Connection reset by authenticating user server ... [preauth]` | 5762, level 4, each |
| dev2 | valid user, password method only (the server does not accept passwords) | the same line | 5762, level 4, each |
| dev3 | `root` (login is forbidden by `PermitRootLogin no`) | `Connection reset by authenticating user root ... [preauth]` | 5762, level 4, each |
| control | login by key | `Accepted publickey for server ...` | 5715, level 3 |
| control | five attempts with user names that do not exist | `Invalid user ...` | 5710 (level 5) and one 5712 (level 10) |

## Result

Alerts before the native rule (observed on 2026-12-07): see the table above. Each series of five failed attempts for a
valid user produced five separate alerts of level 4 and no summary alert.

### With rule 151001 deployed (alerts.json)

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

How it was tested: by running the series from the main PC and reading `alerts.json` on the manager (this rule works on
ordinary log lines, so `wazuh-logtest` would be possible, but no API credentials were at hand).

## False positives and exclusions

Not analysed yet. From general knowledge: a monitoring or inventory system that opens SSH connections and closes
them without logging in, and a misconfigured automation with a wrong key. In this lab the main PC must be in the
ignore list of fail2ban for the tests, which has no effect on the rule. No exclusions are defined; behavior on normal
activity is measured on a baseline in stage 6.

## Analyst actions

Check the source address and whether it belongs to a known administrator or tool. Read the journal around the series for
the user names tried and for a successful login from the same address afterwards (a series of failures followed by a
success is the dangerous case). Look at what fail2ban did with the address. If the source is unknown, block it at the
firewall, review the authorized keys of the targeted user and rotate them if there is any doubt.

## References

- https://attack.mitre.org/techniques/T1110/
