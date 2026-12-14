# Validate and replay the first DNS rule

Status: the supplied isolated replay summary confirms three positive alerts and four negative
controls with SID 9001001 revision 1. See the [recorded result](#recorded-result).
The preceding [development capture](dns-dev.md) produced seven observed request/response pairs.

The candidate [signature](../../rules/suricata/dac_dns.rules) is SID 9001001, revision 1. It uses
`dns.query`, a minimum buffer size of 50, and a whole-label hexadecimal pattern. The source is
`$HOME_NET`, the destination is `any`, and only the request direction is inspected. A DNS answer
echoing a query name must not produce another project alert.

This procedure starts a separate offline process with only the project rule file. It does not
install the rule into the live sensor or restart its service. Keep the existing raw pcap for the
initial check; publication and an additional replay on anonymized fixtures come later.

## 1. Put the rule file on GW

Copy `rules/suricata/dac_dns.rules` from the working tree to `/tmp/dac_dns.rules` on GW, using the
existing lab transfer method. The commands below use GW's installed Suricata 8.0.8 and configuration.

`-S` loads only the specified signature file for this process. The live service's rule set is
unchanged. Check the installed rule lists for SID collisions before subsequent live deployment;
an isolated `-S` test does not establish that the candidate SID is free in the live rule set.

## 2. Validate on GW

In Bash:

```bash
dac_check_dir=$(mktemp -d "$HOME/dac-dns-check.XXXXXX")
sudo suricata -T -c /etc/suricata/suricata.yaml -S /tmp/dac_dns.rules --init-errors-fatal --set unix-command.enabled=no --user "$USER" --group "$(id -gn)" -l "$dac_check_dir"
```

Expected: the configuration test succeeds and one project signature loads. If validation fails,
stop here and save the error. Do not infer successful rule loading from the process starting.
The standalone `-T` output has not yet been supplied; the later replay summary establishes that
the native engine emitted the project alerts. Preserve the configuration-test result separately.

The temporary directory receives this process's relative log outputs. The command socket is disabled
for this process, and the explicit user/group overrides allow it to write to the invoking account's
private directory after dropping privileges. Use the current configuration's relative EVE filename,
`eve.json`, and keep this output separate from `/var/log/suricata/eve.json`.

## 3. Replay the saved pcap

After validation succeeds, run in the same GW terminal:

```bash
read -r -p 'Path to the saved dns-dev.pcap: ' dac_pcap
ls -lh -- "$dac_pcap"
```

Enter the full path created by the earlier tcpdump command. If the file is absent, locate the
original capture before continuing. Do not use a directory containing several captures as the input.

```bash
dac_replay_dir=$(mktemp -d "$HOME/dac-dns-replay.XXXXXX")
printf 'Replay output: %s\n' "$dac_replay_dir"
sudo suricata -c /etc/suricata/suricata.yaml -r "$dac_pcap" -S /tmp/dac_dns.rules --runmode single --init-errors-fatal --set unix-command.enabled=no --user "$USER" --group "$(id -gn)" -l "$dac_replay_dir"
```

Expected: this offline run finishes normally. It reads the capture without sending its packets
onto the network. Check the startup/shutdown output for loading errors, processed packets, and any
checksum or parser problems before interpreting a missing alert. Checksum validation is not disabled
by this command; investigate a checksum problem if the engine reports one.

## 4. Read only the replay result

There are two distinct EVE files:

| File | Purpose |
|---|---|
| `/var/log/suricata/eve.json` | Output of the running sensor used for the [live check](dns-live.md) |
| `$dac_replay_dir/eve.json` | Output of the separate `-r` process from step 3; this is the file to inspect |

In the same terminal as step 3, after Suricata exits, print the exact replay filename:

```bash
printf 'Replay EVE: %s/eve.json\n' "$dac_replay_dir"
ls -lh -- "$dac_replay_dir/eve.json"
```

The expected path is under a newly created directory such as
`/home/<lab-user>/dac-dns-replay.ABC123/eve.json`. `ABC123` is an example; use the path from the run.
The `-l` argument in step 3 selected that output directory.

If the terminal was closed and the variable is lost, locate the files without running the capture again:

```bash
find "$HOME" -maxdepth 2 -type f -path '*/dac-dns-replay.*/eve.json' -print
read -r -p 'Full path to the replay eve.json: ' dac_replay_eve
ls -lh -- "$dac_replay_eve"
```

Enter the full filename for the intended run. If several results exist, use the directory printed by
that replay command; do not silently select a different run. If there are no results, inspect the
step 3 command output before attempting another replay.

For the recovered-path case, replace only the first line of the reader below with
`python3 - "$dac_replay_eve" <<'PY'`. Leave the Python body and the closing `PY` line unchanged.
Otherwise, in the original terminal run:

```bash
python3 - "$dac_replay_dir/eve.json" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

source = Path(sys.argv[1]).expanduser().resolve()
live_directory = Path('/var/log/suricata').resolve()
if source == live_directory or live_directory in source.parents:
    raise SystemExit('Select the isolated dac-dns-replay.*/eve.json file, not the live sensor log')
if not source.is_file():
    raise SystemExit(f'Replay EVE file not found: {source}')
print('Input EVE:', source)
counts = Counter()
requests = set()
responses = set()
alerts = []
with source.open(encoding='utf-8') as handle:
    for line in handle:
        event = json.loads(line)
        event_type = event.get('event_type')
        counts[event_type] += 1
        dns = event.get('dns') or {}
        names = [query.get('rrname', '') for query in dns.get('queries', [])]
        if dns.get('rrname'):
            names.append(dns['rrname'])
        names = [name for name in names if name.lower().rstrip('.').endswith('.dac.test')]
        if event_type == 'dns':
            if dns.get('type') in ('query', 'request'):
                requests.update(names)
            elif dns.get('type') in ('answer', 'response'):
                responses.update(names)
        if event_type == 'alert' and event.get('alert', {}).get('signature_id') == 9001001:
            alerts.append({
                'time': event.get('timestamp'), 'sid': event['alert']['signature_id'],
                'revision': event['alert'].get('rev'), 'names': names,
                'src': event.get('src_ip'), 'dst': event.get('dest_ip'),
                'direction': event.get('direction'),
            })
print('Event types:', dict(counts))
print('Distinct DNS requests/responses:', len(requests), len(responses))
for name in sorted(requests):
    print('DNS REQUEST', name)
print('Project alerts:', len(alerts))
for alert in alerts:
    print(json.dumps(alert))
PY
```

This reader is diagnostic output, not a substitute for the engine or the later CI assertions.
It handles both current and older DNS EVE name representations. All seven queries, including the
four negatives, must be parsed; zero alerts in an unparsed or empty capture is not a negative pass.
The input-path check prevents accidentally interpreting the default live log as an isolated test result.

During the first attempt to read the result, the user selected the live `/var/log/suricata/eve.json`.
That output contained 13,293 DNS events, 64,128 SMB events, and zero project alerts. It confirms the
selected log contained broader live traffic; it does not establish success or failure of the isolated
rule replay. The original local output is not committed as detection evidence.

Prediction for the existing 14-packet capture, assuming each request is present once:

- Seven distinct DNS requests and seven distinct response names.
- Three alerts of SID 9001001: the names marked `dev1`, `dev2`, and `dev3`.
- No project alerts for `neg1`-`neg4`, and no additional project alerts on responses.

## Recorded result

The subsequent reader output supplied as local `out3.txt` selected the isolated replay EVE file.
It reports 14 DNS records, 3 alerts, 7 flows, and 1 stats record, with seven distinct request names
and seven response names. The seven request names match the development capture. Exactly three
alerts of SID 9001001 revision 1 match `dev1`, `dev2`, and `dev3`, all in the request direction.
The four controls and answer records have no project alert in this reported replay.

The [anonymized replay summary](../../tests/suricata/dns-long-hex-label/replay-summary.json) preserves
the counts and alert details. The standalone configuration-test output and replay process exit status
were not included in that reader output. The original pcap was later received and verified locally,
and anonymized fixtures were prepared.

The subsequent [automated fixture replay](fixture-replay.md) and [live check](dns-live.md) both
passed on GW. Each procedure links to its own results.
