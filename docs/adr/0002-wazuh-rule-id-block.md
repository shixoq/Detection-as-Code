# ADR 0002. Wazuh rule ID block and the link between Sigma and native rules

Status: accepted
Date: 2026-11-29

## Context

The project writes native Wazuh rules next to Sigma rules. Wazuh recommends the ID range 100000-120000 for custom
rules, but the manager in the lab already loads a large third-party rule set (SOCFortress) installed into
`/var/ossec/etc/rules/`. Measured on the manager on 2026-11-29: 2211 rules in that directory, about 1400 of them in
100000-119999, and further blocks at 200000, 400000, 700000 and 900000. The range 130000-199999 contained no rules.
Two rules with the same ID stop the manager from starting, so IDs cannot be chosen casually.

Wazuh also ships its own rules for Sysmon and Windows events (for example 92027, 92032, 92057 and 67027 were observed
firing on lab events). They are not in `/var/ossec/etc/rules/`.

Sigma rules are identified by a UUID, Wazuh rules by an integer.

## Decision

1. All native Wazuh rules of this project use IDs 150000-159999.
   - 150000-150999: Windows host detections
   - 151000-151999: Linux and services
   - 152000-152999: network detections
   - the rest is reserved
2. Rules live in the repository under `rules/wazuh/` and are deployed to the manager as separate files named
   `dac_*.xml` in `/var/ossec/etc/rules/`. Files of other rule sets are never edited.
3. A native rule carries the UUID of the corresponding Sigma rule in an `<info type="text">` element. A later change to
   `scripts/check_metadata.py` will check that both sides refer to each other. Whether Wazuh accepts this element with
   that type is verified when the first native rule is written.
4. Before a new rule is deployed, its ID is checked against the manager with
   `grep -r 'rule id="<ID>"' /var/ossec/etc/rules/ /var/ossec/ruleset/rules/`.

## Consequences

- No collision with the SOCFortress set (blocks 100000-119999, 200000, 400000, 700000, 900000) or with the Wazuh
  ruleset at the time of writing. The block is outside the range Wazuh recommends; the manager already accepts IDs
  above 120000, so this is expected to work, and it is confirmed by loading the first rule.
- Our rules can overlap with existing ones on the same event. Which of two overlapping rules produces the alert is
  checked for every detection by running the scenarios in the lab and reading `alerts.json`, and recorded in its
  write-up. `wazuh-logtest` cannot be used for Windows events: it decodes them as plain JSON, so the Windows rules never
  see them (see the write-up of the first detection).
- Observed so far (one detection): when a built-in rule of a higher level and our rule both match, the built-in alert
  stays; when the built-in match has a lower level, our alert replaces it. This is an inference, not a documented
  guarantee of the engine.
- An update of the third-party rule set could take IDs in 150000-159999. This is checked after each update.

## Verified and not verified

- Verified: the manager loads rule 150001 with `<info type="text">` and the MITRE IDs T1059.001 and T1027.010, and the
  rule fires (the first native rule, 2026-11-30). The manager accepts rule IDs in the 150000 block.
- Not verified: that the engine always keeps the alert of the higher level when two rules match. One detection gives
  three observations that agree with it, which is not enough to rely on.
