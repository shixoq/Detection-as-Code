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
- Our rules can overlap with existing ones on the same event. Which of two overlapping rules produces the alert is not
  assumed here; it is checked with `wazuh-logtest` for every detection and recorded in its write-up.
- An update of the third-party rule set could take IDs in 150000-159999. This is checked after each update.

## Not verified

- That `<info type="text">` is the right element for the Sigma UUID.
- The behavior of overlapping rules (see above).
