# Validate and replay the HTTP PE candidate

Status: the corrected runner passed native `-T` and all three HTTP replays on Suricata 8.0.8;
the DNS regression run also passed. The [write-up](../../docs/detections/http-pe-download.md) records
the detection scope and observed development traffic.

The updated `build/dac-http-pe-fixtures-v2.tar.gz` contains the runner, offline configuration,
both project rule files, both fixture manifests, all six anonymized pcaps and the corresponding
replay/provenance documentation. It contains no original pcap or lab endpoint addresses.
The offline `HOME_NET` is `192.0.2.0/24`, matching the anonymized clients.

## First-run checker correction

The supplied report screenshot shows `configuration_valid: true` and a failure on `http-mixed`
with `HTTP event has unexpected protocol or endpoints`. The checker incorrectly required
`app_proto` on HTTP transaction records. Suricata 8.0.8's
[HTTP logger](https://github.com/OISF/suricata/blob/suricata-8.0.8/src/output-json-http.c)
does not add that field. HTTP records now accept its absence, while rejecting an incompatible
value when present. Client-to-server HTTP endpoints and server-to-client alert direction,
protocol, endpoints, SID/revision and transaction identity remain checked.

That initial report alone did not establish alert counts. If a future run fails, the checker now
distinguishes unexpected `app_proto` from incorrect endpoints and includes the observed values.

## 1. Transfer the bundle to GW

Use the existing transfer method to put the updated archive at `/tmp/dac-http-pe-fixtures-v2.tar.gz`.
In Bash on GW:

```bash
dac_pe_replay_dir=$(mktemp -d "$HOME/dac-http-pe-replay.XXXXXX")
tar -xzf /tmp/dac-http-pe-fixtures-v2.tar.gz -C "$dac_pe_replay_dir"
python3 "$dac_pe_replay_dir/scripts/test_suricata.py" --manifest tests/suricata/http-pe-download/fixtures.json
```

Do not use sudo. This starts a separate offline process; it does not reload the running service.
The runner checks the engine version and fixture hashes, validates configuration with `-T`,
and replays each pcap using only SID 9001002 via `-S`. EVE goes to new private output directories.
Checksums remain enabled with `-k all`.

Predicted output:

```text
Suricata 8.0.8
PASS configuration and rule loading
PASS http-mixed: 8 HTTP transactions, 3 alerts
PASS http-positive: 3 HTTP transactions, 3 alerts
PASS http-negative: 5 HTTP transactions, 0 alerts
Report: <new HTTP output directory>/report.json
```

The checker requires every declared HTTP method, URL, response status, MIME type and body length.
It correlates alerts by flow and transaction IDs and validates exact URL/counts, SID/revision,
`to_client` and server-to-client endpoints. Matching counts on the wrong cases do not pass.
Body hashes in the manifest document local pcap inspection; the native checker uses HTTP metadata
and alert records, not a file-hash logging requirement.

## 2. Check DNS regressions

After HTTP passes, use the same extended runner for the unchanged DNS fixtures:

```bash
python3 "$dac_pe_replay_dir/scripts/test_suricata.py"
```

Expected: configuration PASS, then DNS mixed 7 pairs / 3 alerts, positive 3 / 3, negative 4 / 0.
It prints a separate report path. Keep both reports, preserving their distinct output directories.

## 3. Return results

Return both console outputs and report files, labelled HTTP and DNS. On a failure return the
reported error and the failing subdirectory's `engine.log`; do not read the live EVE log for this
test. Do not interpret a lack of negative alerts as success unless the declared HTTP traffic was
parsed. Live rule installation and collision checks follow only after the isolated run succeeds.

## Reviewed successful result

The supplied [HTTP report](../../tests/suricata/http-pe-download/fixture-report.json) and
[DNS report](../../tests/suricata/http-pe-download/dns-regression-report.json) both record successful
configuration validation and all three fixture checks, matching the predictions above.
The next lab step is [live rule preflight and verification](http-pe-live.md).
