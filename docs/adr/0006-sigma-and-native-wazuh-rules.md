# ADR 0006. Sigma rules next to native Wazuh and Suricata rules

Status: accepted
Date: 2026-12-29

## Context

The project wants portable detections that can be tested in CI, and alerts in the lab's own SIEM. Wazuh does not read
Sigma rules. Some detections also depend on things that are natural in Wazuh, such as frequency correlation over
journal messages (SSH) or fields of the auditd decoder.

## Decision

- Windows host detections are written in Sigma first. Where the lab needs its own alert, a native Wazuh rule repeats
  the logic and points to the Sigma id.
- Linux detections are native Wazuh rules with test inputs in `tests/wazuh/`.
- Network detections are Suricata rules; a native Wazuh rule selects their alerts by signature id.
- CI tests Sigma rules on samples and Suricata rules on pcaps. Native Wazuh rules are tested in the lab with
  `wazuh-logtest` or a live run.

## Consequences

- The Sigma and Wazuh forms are two implementations and can drift apart. A passing CI says nothing about the Wazuh form.
- Some Sigma rules have no native form (whoami, local Administrators).
- A built-in Wazuh rule with a higher level can take an event instead of a project rule (seen with rule 92057 for
  encoded PowerShell), so "the Sigma rule matches" does not mean "the project rule raises the alert".
