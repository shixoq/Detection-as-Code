# detection-as-code

Detections as code: hypothesis, rule, testing on real lab events, false-positive analysis,
CI validation, and MITRE ATT&CK coverage mapping.

> **Status:** work in progress (stage 0, preparation). The tables below are filled in as stages are completed.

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

- **Server** (Ubuntu Server 26.04.1, 8 GB RAM, runs 24/7): Wazuh manager, Docker services
  (AdGuard Home, Samba), auditd. Access is via SSH keys over Tailscale only, with no port forwarding.
- **Main PC**: a VM with the Wazuh indexer and dashboard, powered on only when alerts need to be reviewed.
  The manager writes alerts to a file, and they are delivered via Filebeat once the VM is back up.
- **Lab**: a Windows VM (Sysmon, Security) and Kali for reproducing techniques.
  Agents send events to the server's manager.
- **Suricata**: network detections (DNS, User-Agent), validated with `suricata -T` and pcap replay.

The Wazuh indexer is deliberately not hosted on the server because of memory constraints.
Resource usage is tracked in `docs/capacity.md`.

## Rule formats

| Format | Location | Purpose |
|---|---|---|
| Sigma | `rules/sigma/` | portable detections (Windows, Linux) |
| Wazuh (XML) | `rules/wazuh/` | native rules and decoders |
| Suricata | `rules/suricata/` | network detections |

## Repository structure

```
.github/       CI (GitHub Actions) and PR template
docs/          plan, detection write-ups, ADRs, runbooks, evaluation results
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

_To be documented in stages 1 and 5._ Roughly:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pre-commit run --all-files
pytest
```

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
