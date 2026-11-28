# detection-as-code

[![CI](https://github.com/shixoq/Detection-as-Code/actions/workflows/ci.yml/badge.svg)](https://github.com/shixoq/Detection-as-Code/actions/workflows/ci.yml)

Detections as code: hypothesis, rule, testing on real lab events, false-positive analysis,
CI validation, and MITRE ATT&CK coverage mapping.

> **Status:** work in progress (stage 1, CI skeleton). The tables below are filled in as stages are completed.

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
- **Server** (Ubuntu Server 26.04.1, 8 GB RAM, runs 24/7): Wazuh agent, auditd, and Docker services added over
  time (AdGuard Home and others). Access is via SSH keys over Tailscale only, with no port forwarding.
  The agent reaches the manager through Tailscale installed inside the Wazuh VM.
- **Lab**: a Windows VM (Sysmon, Security) and Kali for reproducing techniques, in the same VMware network as the
  Wazuh VM. Agents send events to the manager.
- **Suricata**: network detections (DNS, User-Agent), validated with `suricata -T` and pcap replay.

Detections are not claimed to run around the clock: events are only collected and alerts raised while the Wazuh VM
is running. Resource usage is tracked in `docs/capacity.md`.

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
tests/         event samples, wazuh-logtest results, pcaps, test runner
```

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
