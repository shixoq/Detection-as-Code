# Replay anonymized DNS fixtures

Status: native configuration validation and all three anonymized fixture replays passed on the
lab's Suricata 8.0.8 installation. The user supplied the runner's report on 2026-12-12.

The [fixture manifest](../../tests/suricata/dns-long-hex-label/fixtures.json) declares three captured
pcaps with expected query names and project alerts. The runner uses the actual Suricata engine,
not a Python implementation of the detection expression.

## Files

- [scripts/test_suricata.py](../../scripts/test_suricata.py): version check, configuration test,
  three offline replays, and checks of parsed DNS request/response and alert names/counts.
- [replay.yaml](replay.yaml): separate offline configuration, with `HOME_NET` containing the
  documentation subnet `192.0.2.0/24`. No live capture interfaces, control socket, user switch,
  remote outputs, or absolute log paths are configured.
- [dac_dns.rules](../../rules/suricata/dac_dns.rules): the same SID 9001001 revision 1 signature
  used for the successful original-capture replay.
- [tests/pcap/dns-long-hex-label/](../../tests/pcap/dns-long-hex-label/README.md): mixed, positive,
  and negative anonymized captures, with provenance.

The required engine version is 8.0.8, as recorded in the manifest. The runner rejects a different
version or a fixture checksum mismatch. It runs without root for offline replay, using a fresh
output directory per invocation and per fixture. Checksum verification is forced with `-k all`.
All expected negative DNS traffic must be parsed; an empty or unparsed capture fails the check.

## Run from a checkout on GW

In the repository root on GW:

```bash
python3 scripts/test_suricata.py
```

The script prints an absolute path to `report.json` under a new `build/suricata-<UTC time>/`
directory. Each subdirectory has that process's `engine.log` and EVE output. The output directory
is selected by the script; there is no manual choice of `/var/log/suricata/eve.json`.
An existing nonempty `--output` directory is rejected to avoid stale results.

## Run the prepared bundle instead

For this first lab run, `build/dac-dns-fixtures.tar.gz` contains only the runner, offline config,
project signature, manifest, three anonymized pcaps, and these fixture instructions/provenance.
It excludes `raw/`, the original account/address data, and the rest of the repository.

Transfer that archive to `/tmp/dac-dns-fixtures.tar.gz` on GW, then run in Bash:

```bash
dac_fixture_dir=$(mktemp -d "$HOME/dac-dns-fixtures.XXXXXX")
tar -xzf /tmp/dac-dns-fixtures.tar.gz -C "$dac_fixture_dir"
python3 "$dac_fixture_dir/scripts/test_suricata.py"
```

The extracted tree preserves repository-relative paths so the script can locate the other files.
It starts a separate offline process and does not restart the live service.

## Prediction before the fixture run

```text
Suricata 8.0.8
PASS configuration and rule loading
PASS dns-mixed: 7 DNS pairs, 3 alerts
PASS dns-positive: 3 DNS pairs, 3 alerts
PASS dns-negative: 4 DNS pairs, 0 alerts
Report: <new output directory>/report.json
```

The expected alerts must be the exact declared `dev1`/`dev2`/`dev3` names, SID 9001001 revision 1,
in the client-to-server direction. An equal alert count on different names is a failure.
The report and engine process exit statuses are checked separately from the original replay summary.

If the script prints `FAIL`, preserve the error and the named output directory. Send the error and
the relevant `engine.log`; do not change the signature to compensate for an output-path or parser
configuration problem without checking its cause. If all checks pass, retain the report as evidence
and then proceed to live SID collision/inclusion checks and deployment. CI wiring follows once
the chosen runtime is verified.

## Recorded result

The reviewed [fixture-report.json](../../tests/suricata/dns-long-hex-label/fixture-report.json) is
the report supplied after running the bundle on GW. It records `configuration_valid: true`,
`engine_version: 8.0.8`, `success: true`, and success for all three fixtures. Query/response
and alert dictionaries exactly match the fixture manifest: mixed 7 pairs / 3 alerts,
positive 3 pairs / 3 alerts, negative 4 pairs / 0 alerts.

The runner records success only after each Suricata subprocess returns zero and the EVE checks
pass. This confirms the anonymized fixtures and isolated configuration work on the lab engine.
The report is a lab result, not a GitHub Actions result. The [CI job](ci.md) is configured and
awaiting its first execution. The [live check on GW](dns-live.md) passed on 2026-12-14.
