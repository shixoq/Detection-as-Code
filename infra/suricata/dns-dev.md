# DNS development capture

Status: run on 2026-12-12. The supplied EVE summary confirms seven request/response pairs, all with
`NOERROR` on `ens33`; the user reported 14 packets captured and 0 dropped. A project signature was
not loaded during this run. See the [anonymized evidence](../../tests/suricata/dns-long-hex-label/README.md)
and the next [rule validation and replay procedure](dns-replay.md).

Hypothesis: a DNS query with a whole label consisting of 50-63 hexadecimal characters is a useful
indicator of data encoded into a hostname. It is not proof of tunneling or exfiltration. The threshold
is a declared first heuristic, not a value established from a production baseline.
The draft [detection write-up](../../docs/detections/dns-long-hex-label.md) records its intended scope.

The first capture uses WS-01 as client, Kali as a temporary UDP DNS server, and GW as passive sensor.
Only harmless generated strings in `dac.test` are queried. The server does not forward requests.
It answers supported A queries with `192.0.2.123`, a documentation address, without contacting that
address. No client DNS configuration needs changing.

The addresses `192.0.2.10` and `192.0.2.20` below are placeholders for WS-01 and Kali respectively;
substitute their current lab IPv4 addresses. Use the procedure only in the lab VMs.

## 1. Prepare Kali

Copy [lab_dns_responder.py](lab_dns_responder.py) from the repository to Kali, for example to
`/tmp/lab_dns_responder.py`, using the existing lab file-transfer method. The script uses only Python's
standard library. Run in Bash:

```bash
date -u +%FT%TZ
sudo python3 -u /tmp/lab_dns_responder.py --bind 192.0.2.20
```

Leave this terminal open. A specific lab address is bound; the script does not serve files or change
the installed resolver. If port 53 cannot be bound, report the error and inspect its owner before
continuing. Do not stop an existing DNS service to make room without reviewing the conflict.

## 2. Start a narrow capture on GW

In a separate terminal on GW:

```bash
date -u +%FT%TZ
dac_capture_dir=$(mktemp -d "$HOME/dac-dns-dev.XXXXXX")
printf 'Capture directory: %s\n' "$dac_capture_dir"
sudo tcpdump -Z "$USER" -i ens33 -nn -s 0 -U -w "$dac_capture_dir/dns-dev.pcap" 'udp port 53 and host 192.0.2.10 and host 192.0.2.20'
```

The new directory prevents accidental overwrite of an earlier run. `-Z "$USER"` drops tcpdump's
privileges to the invoking account after opening the interface, allowing it to write inside that
account's private directory. Keep the capture command running while WS-01 sends the queries.
The filter includes only UDP DNS between the two test VMs.
The raw pcap stays on GW outside the repository until it is reviewed and anonymized.

## 3. Send development queries from WS-01

In PowerShell on WS-01, enter the same lab IPv4 address used by the Kali responder. Choose `r` for
the original capture procedure or lowercase `l` for the live signature check after reload.

```powershell
(Get-Date).ToUniversalTime().ToString('o')
$dnsServer = Read-Host 'Kali lab IPv4 address'
if ($dnsServer -notmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}$' -or -not [ipaddress]::TryParse($dnsServer, [ref]$null)) {
    throw 'Expected the IPv4 address of the lab responder'
}
$prefix = Read-Host 'Run type (r for capture, l for live)'
if ($prefix -cnotin @('r', 'l')) { throw 'Choose r or lowercase l' }
$runTag = $prefix + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
Write-Host "Run tag: $runTag"
$hexText = '0123456789abcdef' * 4
$cases = @(
    @{ Case = 'neg1-short'; Name = "ordinary.neg1.$runTag.dac.test" },
    @{ Case = 'neg2-hex49'; Name = $hexText.Substring(0,49) + ".neg2.$runTag.dac.test" },
    @{ Case = 'neg3-many-short'; Name = "host01.host02.host03.host04.host05.host06.host07.host08.host09.host10.neg3.$runTag.dac.test" },
    @{ Case = 'neg4-nonhex50'; Name = ('g' * 50) + ".neg4.$runTag.dac.test" },
    @{ Case = 'dev1-hex50'; Name = $hexText.Substring(0,50) + ".dev1.$runTag.dac.test" },
    @{ Case = 'dev2-hex63'; Name = $hexText.Substring(0,63) + ".dev2.$runTag.dac.test" },
    @{ Case = 'dev3-inner-hex55'; Name = 'branch.' + $hexText.Substring(0,55) + ".dev3.$runTag.dac.test" }
)
foreach ($case in $cases) {
    Write-Host "$($case.Case): $($case.Name)"
    Resolve-DnsName -Name ($case.Name + '.') -Server $dnsServer -Type A -DnsOnly -NoHostsFile -NoRecursion -QuickTimeout
}
```

Every supported query should return `192.0.2.123`. The absolute trailing dot and explicit server avoid
search-suffix expansion; the per-run label distinguishes captures. Kali should log each query with
`rcode=0`. A timeout is a reachability or responder issue, not the expected outcome of a negative rule test.

For a live run, continue with [the live EVE reader](dns-live.md#5-check-live-eve-on-gw) using the printed tag.
The capture and pre-deployment summary below apply to `r` runs.

The clock readings help investigate the year discrepancy in the earlier HTTP record. They do not
explain it automatically or replace packet timestamps in the evidence.

## 4. Stop the capture and inspect DNS events

After all seven lookups finish, stop tcpdump on GW with Ctrl+C. Keep the saved directory path and
the summary of captured/dropped packets. Then stop the temporary responder on Kali with Ctrl+C.

On GW, read only the generated zone's records:

```bash
sudo python3 - <<'PY'
import json
from collections import deque

rows = deque(maxlen=40)
with open('/var/log/suricata/eve.json', encoding='utf-8') as handle:
    for line in handle:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        dns = event.get('dns') or {}
        queries = dns.get('queries') or []
        names = [item.get('rrname', '') for item in queries]
        if dns.get('rrname'):
            names.append(dns['rrname'])  # compatibility with DNS EVE version 2
        names = [name for name in names if name.lower().rstrip('.').endswith('.dac.test')]
        if not names or event.get('event_type') not in ('dns', 'alert'):
            continue
        rows.append({
            'time': event.get('timestamp'), 'type': event.get('event_type'),
            'interface': event.get('in_iface'), 'src': event.get('src_ip'),
            'dst': event.get('dest_ip'), 'dns_type': dns.get('type'),
            'names': names, 'rcode': dns.get('rcode'),
            'sid': (event.get('alert') or {}).get('signature_id'),
        })
for row in rows:
    print(json.dumps(row))
if not rows:
    print('NO DAC DNS EVENTS')
PY
```

Check the run tag and timestamp to distinguish this run from earlier attempts. The reader includes
both DNS log versions and any existing alert with DNS metadata. No project alert is expected yet.
Before adding a signature, retain a representative full DNS request record locally to confirm the
exact parser format, and inspect the sensor's `rule-files` list and candidate SID collisions.

## Expected behavior of the first rule

These predictions were recorded before writing or deploying the rule. All seven queries should be
valid, parsed DNS; the distinction below is matching behavior, not resolver success.

| Case | Name property | Future project alert |
|---|---|---|
| neg1 | Short ordinary labels | No |
| neg2 | One 49-character hex label | No |
| neg3 | Long full name built from short labels | No |
| neg4 | 50-character label outside the hex alphabet | No |
| dev1 | One 50-character hex label | Yes |
| dev2 | One 63-character hex label | Yes |
| dev3 | Inner 55-character hex label | Yes |

Capture results and alerts must be recorded as observed. Existing ET alerts are separate from the
future project's SID. Repeated requests may produce additional packets or records; do not assume an
exact packet count without inspecting the capture.

## Next step after the capture

The supplied event summary has been reviewed and the first signature is written as candidate SID
9001001. Follow [dns-replay.md](dns-replay.md) for native validation and replay of the saved capture.
Obtain and review an anonymized copy, repeat isolated replay, and split positive/negative fixtures
by these scenarios while preserving provenance. Confirm SID availability before deploying and repeating
the live controls. CI, metadata checks, and Wazuh ingestion follow with the rule.
DNS over TCP and encrypted DNS are not exercised by this UDP-only responder and initial capture.
