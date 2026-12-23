# detection-as-code

[![CI](https://github.com/shixoq/Detection-as-Code/actions/workflows/ci.yml/badge.svg)](https://github.com/shixoq/Detection-as-Code/actions/workflows/ci.yml)

Detections as code: hypothesis, rule, testing on real lab events, false-positive analysis,
CI validation, and MITRE ATT&CK coverage mapping.

> **Status:** stage 4 (Suricata) is in progress. Windows and Linux detections are lab-tested.
> Both network detections passed GW replay, live cases and GitHub CI. Their alerts reach Wazuh as native rules 153001 and 153002.

## About

MVP goal: 6-8 detections (Sigma, native Wazuh rules, Suricata), each taken through a full cycle:

1. **Hypothesis**: what the attacker does and what trace it leaves behind.
2. **Rule**: a Sigma file and, where needed, a native Wazuh rule sharing the same ID.
3. **Test**: anonymized positive/negative event samples from the lab.
4. **False-positive analysis** and tuning.
5. **CI**: linting, metadata checks, conversion, and test runs.
6. **Coverage**: an ATT&CK Navigator layer generated from rule tags.

Each detection has its own write-up in [`docs/detections/`](docs/detections/).

## Architecture

- **Main PC**: a VMware VM running Wazuh all-in-one (manager, indexer, dashboard). It is powered on while rules
  are developed and alerts are reviewed. While it is off, agents buffer events and deliver them after it is back up.
  The decision and its limits are recorded in
  [`docs/adr/0001-wazuh-allinone-in-vm.md`](docs/adr/0001-wazuh-allinone-in-vm.md).
- **Server** (Ubuntu Server 26.04.1, 8 GB RAM, powered on when needed): Wazuh agent, auditd, fail2ban and Docker.
  No application services are installed (see [`docs/adr/0003-no-adguard-samba.md`](docs/adr/0003-no-adguard-samba.md)).
  Access is via SSH keys over Tailscale only, with no port forwarding.
  The agent reaches the manager through Tailscale installed inside the Wazuh VM.
- **Lab**: a Windows VM (Sysmon, Security) and Kali for reproducing techniques, in the same VMware network as the
  Wazuh VM. Agents send events to the manager.
- **Suricata** 8.0.8 on the [passive GW sensor](docs/adr/0004-suricata-passive-lab-sensor.md) records DNS and HTTP
  alerts in EVE; a Wazuh agent on GW delivers them to the manager.

Wazuh processes events while the manager VM is running. Suricata logs alerts locally on GW
independently of the manager. Resource usage is tracked in `docs/capacity.md`.

## Rule formats

| Format | Location | Purpose |
|---|---|---|
| Sigma | `rules/sigma/` | portable detections (Windows, Linux) |
| Wazuh (XML) | `rules/wazuh/` | native rules and decoders |
| Suricata | `rules/suricata/` | network detections |

## Repository structure

```
.github/       CI (GitHub Actions) and PR template
docs/          detection write-ups, ADRs, capacity log, runbooks, evaluation results
eval/          scenarios and results of the quality evaluation
infra/         compose files, Wazuh notes, Ansible (no secrets)
rules/         Sigma, Wazuh, and Suricata rules
scripts/       metadata checks, Navigator layer generation
tests/         event samples, Wazuh test inputs, pcaps, test runner
```

## Detections

The host detections cover Windows (stage 2) and Linux (stage 3). SSH, `authorized_keys`, and sudoers audit
detections were validated live. Evaluation on unseen scenarios is planned for stage 6.

Linux detections use native Wazuh rules with positive and negative inputs in `tests/wazuh/`.
The current CI validates and converts Sigma rules; it does not run the native Wazuh rules against those inputs.
Automated sample tests are planned for stage 5, and false-positive rates will be measured in stage 6.

| Detection | ATT&CK | Sigma rule | Wazuh rule | Write-up |
|---|---|---|---|---|
| PowerShell encoded command | T1059.001, T1027.010 | `proc_creation_win_powershell_encoded_command.yml` | 150001 | [write-up](docs/detections/powershell-encoded-command.md) |
| Scheduled task with an interpreter or a public folder binary | T1053.005 | `win_security_scheduled_task_suspicious_action.yml` | 150002 | [write-up](docs/detections/scheduled-task-creation.md) |
| User added to the local Administrators group | T1098 | `win_security_user_added_to_local_administrators.yml` | none (built-in rule 60154 covers it) | [write-up](docs/detections/user-added-to-local-administrators.md) |
| Local user created with a dollar sign name | T1136.001 | `win_security_local_user_created_dollar_name.yml` | 150003 | [write-up](docs/detections/hidden-local-account-creation.md) |
| LSASS memory read by an unexpected process | T1003.001 | `proc_access_win_lsass_memory_read.yml` | 150004 | [write-up](docs/detections/lsass-memory-read.md) |
| Repeated SSH failures followed by a successful login | T1110, T1078 | none (native Wazuh rules 151001, 151002) | 151001, 151002 | [write-up](docs/detections/ssh-repeated-failed-logins.md) |
| SSH `authorized_keys` modified | T1098.004 | none (native Wazuh rule) | 151003 | [write-up](docs/detections/authorized-keys-modification.md) |
| Sudoers configuration modified | T1548.003 | none (native Wazuh rule) | 151004 | [write-up](docs/detections/sudoers-modification.md) |

### Network detections

[DNS query with a long hexadecimal label](docs/detections/dns-long-hex-label.md) (T1071.004) uses
[Suricata SID 9001001 rev 1](rules/suricata/dac_dns.rules). On 2026-12-14, each of three positive
cases triggered once on GW and all four controls produced zero matches. The [Suricata CI job](infra/suricata/ci.md)
passed in PR #18 and on `main`. In Wazuh its alerts surface as native rule 153001 (level 8).

[PE file download over plaintext HTTP](docs/detections/http-pe-download.md) (T1105) uses SID
9001002 rev 1. Native configuration validation and replay on GW passed: mixed 8 HTTP transactions
/ 3 alerts, positive 3 / 3, negative 5 / 0. DNS regressions also passed with the extended runner.
The live check on 2026-12-16 also passed all eight cases, with three project alerts and none on
the five controls. The HTTP replay and the DNS regression also passed in
GitHub CI on 2026-12-16 (PR #19 and `main`).

## MITRE ATT&CK coverage

_The coverage table and Navigator layer will appear after stage 5._

## Evaluation results

_Will appear after stage 6: detection rate per rule, misses, and false positives
on a "calm" activity set. Caveats: small sample size, single data source (one lab)._

## Running checks locally

The same checks that CI runs (Python 3.11 or newer):

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
yamllint --strict .yamllint.yml .github rules docs/detections/_template.yml
sigma check --fail-on-issues rules/sigma
python scripts/check_metadata.py
```

Rule tests and coverage generation will be documented in stage 5.

## Principles

- A rule without a test and a write-up does not reach `main`.
- No real data goes into the repository, only anonymized samples.
- Wazuh secrets, keys, and certificates are kept outside git.
- Detections only observe and report, with no automatic blocking.
- Attack techniques are reproduced only in lab VMs.
- Third-party rules are used only with attribution, license information, and my own tests.

## License

MIT, see [`LICENSE`](LICENSE). Rules taken from third-party sources keep the license and
authorship of the original (stated in the rule metadata).
