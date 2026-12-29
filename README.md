# detection-as-code

[![CI](https://github.com/shixoq/Detection-as-Code/actions/workflows/ci.yml/badge.svg)](https://github.com/shixoq/Detection-as-Code/actions/workflows/ci.yml)

A home-lab detection engineering project: detections for Windows, Linux and network traffic kept as code, tested on
real lab events, checked in CI and evaluated on attack scenarios that were not used to write them.

- **11 detections** written as Sigma, native Wazuh and Suricata rules, each with a write-up.
- **CI** lints and converts the rules, runs every Sigma rule against positive and negative samples and replays pcaps
  through Suricata.
- **Evaluation** on a frozen rule set: 11 of 21 attack scenarios detected. The misses are explained, not hidden.

## Results

Rules were frozen at `v0.6-tests` and the scenarios committed before the first run.
Method, every miss and the limitations: [docs/RESULTS.md](docs/RESULTS.md).

| Measure | Result |
|---|---|
| Attack scenarios detected | 11 of 21 executed (project rules only) |
| Project alerts in 2.93 hours of ordinary activity | 0 |
| Known false positive | Process Explorer triggers the LSASS rule |

The most useful findings were simple evasions: a renamed binary, the short `-e` flag and `sed -i`, which replaces a
file through a rename. The PowerShell and `authorized_keys` rules were fixed after the run; the numbers above are
those of the first run. The scenarios were written by an AI assistant that had seen the rules, so this is not an
independent test.

## Architecture

```mermaid
flowchart LR
    subgraph lab["VMware lab network"]
        win["Windows VM<br/>Sysmon, Security log"]
        kali["Kali<br/>reproduces techniques"]
        gw["GW sensor<br/>Suricata"]
        wazuh["Wazuh all-in-one VM<br/>manager, indexer, dashboard"]
    end
    server["Ubuntu server<br/>auditd, sshd"]
    win -- agent --> wazuh
    gw -- "agent: eve.json" --> wazuh
    server -- "agent over Tailscale" --> wazuh
```

- The manager VM runs when rules are developed; agents buffer events while it is off
  ([ADR 0001](docs/adr/0001-wazuh-allinone-in-vm.md)).
- The physical server has SSH key access over Tailscale only and runs no application services
  ([ADR 0003](docs/adr/0003-no-adguard-samba.md)).
- Suricata works as a passive sensor on the lab gateway ([ADR 0004](docs/adr/0004-suricata-passive-lab-sensor.md)).
- Detections only observe and report; nothing is blocked automatically.

## Detections

| Detection | ATT&CK | Rules | Write-up |
|---|---|---|---|
| PowerShell encoded command | T1059.001, T1027.010 | Sigma, Wazuh 150001 | [write-up](docs/detections/powershell-encoded-command.md) |
| Whoami execution | T1033 | Sigma | [write-up](docs/detections/whoami-execution.md) |
| Suspicious scheduled task | T1053.005 | Sigma, Wazuh 150002 | [write-up](docs/detections/scheduled-task-creation.md) |
| User added to local Administrators | T1098 | Sigma (built-in Wazuh 60154) | [write-up](docs/detections/user-added-to-local-administrators.md) |
| Local user with a `$` name | T1136.001 | Sigma, Wazuh 150003 | [write-up](docs/detections/hidden-local-account-creation.md) |
| LSASS memory read access | T1003.001 | Sigma, Wazuh 150004 | [write-up](docs/detections/lsass-memory-read.md) |
| SSH repeated failures, then success | T1110, T1078 | Wazuh 151001, 151002 | [write-up](docs/detections/ssh-repeated-failed-logins.md) |
| `authorized_keys` modified | T1098.004 | Wazuh 151003 | [write-up](docs/detections/authorized-keys-modification.md) |
| sudoers modified | T1548.003 | Wazuh 151004 | [write-up](docs/detections/sudoers-modification.md) |
| DNS query with a long hex label | T1071.004 | Suricata 9001001, Wazuh 153001 | [write-up](docs/detections/dns-long-hex-label.md) |
| PE download over HTTP | T1105 | Suricata 9001002, Wazuh 153002 | [write-up](docs/detections/http-pe-download.md) |

## How a detection is made

1. **Hypothesis**: what the attacker does and what trace it leaves.
2. **Rule**: Sigma for portable host logic, native Wazuh XML where the lab needs it, Suricata for traffic.
3. **Samples**: reduced positive and negative events from the lab.
4. **False-positive analysis** in the write-up.
5. **CI**: linting, metadata checks, conversion and tests; a failing check blocks the merge.

## MITRE ATT&CK coverage

Generated from the rules by `scripts/make_navigator_layer.py`. A covered technique does not mean that every way of
using it is detected. Native Wazuh rules are checked in the lab, not in CI. To view the matrix, load the
`navigator-layer` artifact of a CI run into the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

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

## Run the checks locally

Python 3.11 or newer and git. `sigma check` downloads MITRE ATT&CK data, so it needs network access.

```bash
git clone https://github.com/shixoq/Detection-as-Code.git
cd Detection-as-Code
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
yamllint --strict .yamllint.yml .github rules docs/detections/_template.yml
sigma check --fail-on-issues rules/sigma
python scripts/check_metadata.py
python -m pytest tests/run_tests.py
python scripts/make_navigator_layer.py --check
```

The Suricata replay runs in CI; see [infra/suricata](infra/suricata/README.md).

## Repository structure

| Path | Content |
|---|---|
| `rules/` | Sigma, Wazuh and Suricata rules |
| `tests/` | event samples, Wazuh test inputs, pcaps, test runner |
| `scripts/` | metadata check, coverage generator, evaluation counting |
| `eval/` | evaluation scenarios, runbook and time windows |
| `infra/` | sensor and telemetry configuration |
| `docs/` | write-ups, [runbooks](docs/runbooks/alert-triage.md), decisions (ADR), results, capacity log |

## Limitations

- One small lab and one data source per detection; the calm data covers only a few hours.
- Sample tests show how the SQLite form of a Sigma rule treats saved events, not how every SIEM treats them.
- No real data is in the repository, only lab samples; secrets and keys are kept outside git.

## License

MIT, see [`LICENSE`](LICENSE). Third-party rules keep the license and authorship of the original.
