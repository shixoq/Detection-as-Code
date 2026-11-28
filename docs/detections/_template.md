---
rule_id: 00000000-0000-0000-0000-000000000000
title: Same title as in the Sigma rule
attack: [TXXXX.XXX]
status: draft   # draft | tested | frozen
---

# Detection title

## Hypothesis

What adversary behavior is expected, and why it leaves a visible trace in the chosen data source.

## Data source

Log source, event IDs or fields the rule depends on, and what must be enabled for the data to exist
(for example, Sysmon configuration or auditd rules).

## Detection logic

The Sigma rule in plain words: which fields are matched, what the condition means, and why.
Link to the rule file and to the native Wazuh rule, if there is one.

## ATT&CK mapping

Tactic, technique and sub-technique, with a link to the MITRE ATT&CK page.

## How it was reproduced

Lab VM, tool or manual steps, exact commands. Reproduction happens only in the lab VMs.

## Result

Did the rule fire in Wazuh? Alert ID or reference, and where the matching samples are stored:
`tests/samples/<rule-id>/positive/` and `negative/`.

## False positives and exclusions

Legitimate activity that triggers the rule, what was observed in the lab, and what exclusions were added.

## Analyst actions

First triage steps after the alert: what to check, what context to collect, when to escalate.

## References

Sources used for the hypothesis and the logic.
