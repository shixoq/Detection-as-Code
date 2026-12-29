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
CI runs every Sigma rule against its positive and negative samples ([ADR 0005](docs/adr/0005-sigma-test-execution.md));
it does not run the native Wazuh rules. False-positive rates will be measured in stage 6.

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

Generated from the rules by `scripts/make_navigator_layer.py`. To see it on the matrix, load `navigator-layer.json`
(the `navigator-layer` artifact of a CI run, or `build/` after running the script) into the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
CI checks Sigma rules against saved samples and Suricata rules by pcap replay. Native Wazuh rules are checked
in the lab, not in CI. A covered technique does not mean that every way of using it is detected.

<!-- coverage:start -->
| Technique | Detection | Sigma | Wazuh | Suricata | Tests |
|---|---|---|---|---|---|
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory Read Access From an Unexpected Process | [rule](rules/sigma/windows/proc_access_win_lsass_memory_read.yml) | 150004 | — | CI: samples, Wazuh: lab |
| [T1027.010](https://attack.mitre.org/techniques/T1027/010/) | PowerShell Encoded Command Execution | [rule](rules/sigma/windows/proc_creation_win_powershell_encoded_command.yml) | 150001 | — | CI: samples, Wazuh: lab |
| [T1033](https://attack.mitre.org/techniques/T1033/) | Whoami Execution | [rule](rules/sigma/windows/proc_creation_win_whoami_exec.yml) | — | — | CI: samples |
| [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Scheduled Task Created With a Script Interpreter or a Public Folder Binary | [rule](rules/sigma/windows/win_security_scheduled_task_suspicious_action.yml) | 150002 | — | CI: samples, Wazuh: lab |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell Encoded Command Execution | [rule](rules/sigma/windows/proc_creation_win_powershell_encoded_command.yml) | 150001 | — | CI: samples, Wazuh: lab |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DAC DNS query with a long hexadecimal label | — | 153001 | 9001001 | CI: pcap replay, Wazuh: lab |
| [T1078](https://attack.mitre.org/techniques/T1078/) | SSH: successful authentication after repeated failures from the same source address | — | 151002 | — | Wazuh: lab |
| [T1098](https://attack.mitre.org/techniques/T1098/) | User Added To the Local Administrators Group | [rule](rules/sigma/windows/win_security_user_added_to_local_administrators.yml) | — | — | CI: samples |
| [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Linux: SSH authorized_keys file modified | — | 151003 | — | Wazuh: lab |
| [T1105](https://attack.mitre.org/techniques/T1105/) | DAC PE header structure in HTTP download | — | 153002 | 9001002 | CI: pcap replay, Wazuh: lab |
| [T1110](https://attack.mitre.org/techniques/T1110/) | SSH: repeated failed authentication of a valid user from one source address | — | 151001, 151002 | — | Wazuh: lab |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local User Account Created With a Dollar Sign Name | [rule](rules/sigma/windows/win_security_local_user_created_dollar_name.yml) | 150003 | — | CI: samples, Wazuh: lab |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Linux: sudoers configuration modified | — | 151004 | — | Wazuh: lab |
<!-- coverage:end -->

![ATT&CK Navigator layer with the covered techniques highlighted](docs/coverage/attack-navigator.png)

## Evaluation results

_Will appear after stage 6: detection rate per rule, misses, and false positives
on a "calm" activity set. Caveats: small sample size, single data source (one lab)._

## Evaluation results

Rules frozen at `v0.6-tests`, scenarios committed before the run. Details and limitations: [docs/RESULTS.md](docs/RESULTS.md).

| Measure | Result |
|---|---|
| Attack scenarios detected | 11 of 21 executed |
| Project alerts in 2.93 hours of ordinary activity | 0 |
| Known false positive | Process Explorer triggers the LSASS rule |

## Running checks locally

The same checks that CI runs (Python 3.11 or newer):

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
yamllint --strict .yamllint.yml .github rules docs/detections/_template.yml
sigma check --fail-on-issues rules/sigma
python scripts/check_metadata.py
python -m pytest tests/run_tests.py
python scripts/make_navigator_layer.py --check
```

Run `python scripts/make_navigator_layer.py` after changing rules to regenerate the coverage table and layer.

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
