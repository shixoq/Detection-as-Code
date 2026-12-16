# HTTP PE development capture

Status: capture completed on 2026-12-16, run `h20261216131036`. The supplied
[protocol summary](../../tests/suricata/http-pe-download/README.md) and locally inspected pcap
match all eight development transactions. Continue with [isolated replay](http-pe-replay.md).
The [write-up](../../docs/detections/http-pe-download.md) records predictions before rule development.

Use WS-01 as client, Kali as a temporary HTTP server on port 8008, and GW as the passive sensor.
Run the client only in WS-01. The server generates fixed cases without reading files. The PE fixture
has a small return stub and no imports. Download it as `.bin` for the upload control; do not execute it.
All eight transactions must succeed, including negative detection controls.

## 1. Start the endpoint on Kali

Copy [lab_http_pe_server.py](lab_http_pe_server.py) to `/tmp/lab_http_pe_server.py` using the existing
lab transfer method. Copy [read_http_pe_eve.py](read_http_pe_eve.py) to `/tmp/read_http_pe_eve.py` on GW.
No external Python packages are needed on either VM.

On Kali, in Bash:

```bash
date -u +%FT%TZ
read -r -p 'Kali lab IPv4 address: ' dac_http_ip
python3 -u /tmp/lab_http_pe_server.py --bind "$dac_http_ip"
```

Keep it running. If port 8008 is occupied, inspect the existing listener before choosing another
port in both the server and procedure. Do not stop another service to make room.

## 2. Capture on GW

On GW, in Bash, enter the current lab IPv4 addresses, not documentation placeholders:

```bash
date -u +%FT%TZ
read -r -p 'WS-01 lab IPv4 address: ' dac_ws_ip
read -r -p 'Kali lab IPv4 address: ' dac_kali_ip
dac_http_dir=$(mktemp -d "$HOME/dac-http-pe-dev.XXXXXX")
printf 'Capture directory: %s\n' "$dac_http_dir"
sudo tcpdump -Z "$USER" -i ens33 -nn -s 0 -U -w "$dac_http_dir/http-pe-dev.pcap" "tcp port 8008 and host $dac_ws_ip and host $dac_kali_ip"
```

Save the directory path. Keep tcpdump running until all client requests finish. Capture only these
two VMs on the selected port. Keep the original pcap private and unchanged. It contains actual lab
endpoints and cannot be committed before review and anonymization.

## 3. Send the eight cases from WS-01

In PowerShell on WS-01:

```powershell
(Get-Date).ToUniversalTime().ToString('o')
$kaliIp = Read-Host 'Kali lab IPv4 address'
if ($kaliIp -notmatch '^([0-9]{1,3}\.){3}[0-9]{1,3}$' -or -not [ipaddress]::TryParse($kaliIp, [ref]$null)) {
    throw 'Expected the IPv4 address of the Kali endpoint'
}
$runTag = 'h' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
$baseUrl = "http://${kaliIp}:8008/dac-pe/$runTag"
$clientDir = Join-Path $env:TEMP ("dac-http-pe-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $clientDir | Out-Null
$peFile = Join-Path $clientDir 'fixture.bin'
Write-Host "Run tag: $runTag"
Write-Host "Client directory: $clientDir"
$cases = @('dev1.exe', 'dev2.dat', 'dev3', 'neg1.exe', 'neg2.bin', 'neg3.bin', 'neg4.bin')
foreach ($case in $cases) {
    $destination = if ($case -eq 'dev1.exe') { $peFile } else { 'NUL' }
    $result = & curl.exe --silent --show-error --fail --noproxy '*' --http1.1 --connect-timeout 3 --max-time 15 -A 'dac-http-pe/1.0' --output $destination --write-out '%{http_code} %{size_download}' "$baseUrl/$case"
    if ($LASTEXITCODE -ne 0) { throw "curl failed for $case; stop and keep the capture" }
    Write-Host "${case}: $result"
}
Get-FileHash -Algorithm SHA256 -Path $peFile | Format-List Algorithm, Hash
$result = & curl.exe --silent --show-error --fail --noproxy '*' --http1.1 --connect-timeout 3 --max-time 15 -A 'dac-http-pe/1.0' -H 'Content-Type: application/octet-stream' -H 'Expect:' --data-binary "@$peFile" --output NUL --write-out '%{http_code} %{size_download}' "$baseUrl/neg5-upload"
if ($LASTEXITCODE -ne 0) { throw 'curl failed for neg5-upload; stop and keep the capture' }
Write-Host "neg5-upload: $result"
```

Save the tag and output. Expect HTTP 200 for each transaction. The three PE downloads and three
binary-header controls have bodies of 1024 bytes; `neg1.exe` has 33 bytes and the upload response
has 20 bytes. The `dev1.exe` hash must be
`ec8a567ba465a3ee463d748d669a083ba83465ffdf50b823f7b308a020ace818`, identical to `dev2.dat`.
The server checks the uploaded body against these same bytes. This client does not execute the fixture. Retain its private temporary directory
until the run is reviewed.

## 4. Stop capture and summarize live protocol events

Stop tcpdump on GW with Ctrl+C and preserve its captured/dropped packet counters. Stop the endpoint
on Kali with Ctrl+C. A zero tcpdump drop counter alone does not establish lossless Suricata inspection.

On GW:

```bash
read -r -p 'Run tag from WS-01: ' dac_http_tag
sudo python3 /tmp/read_http_pe_eve.py --tag "$dac_http_tag"
sha256sum "$dac_http_dir/http-pe-dev.pcap"
```

If the directory variable was lost, use the exact saved path. The reader scans the current live EVE
file twice. It correlates file and alert metadata by flow and transaction IDs without printing
endpoints or IDs. It reports eight per-case HTTP counts, status/length, available file states and
existing alert SIDs. It does not reconstruct response bytes or establish completeness by itself.

Expect one HTTP record per case, HTTP 200, and `ens33`. Existing ET alerts may occur; these are
observations to compare, not evidence for the future project rule. A missing `fileinfo` record may
mean logging is disabled, not that the body is absent. Keep any representative full records private
if further parser inspection is needed. Missing HTTP rows require checking logging, rotation,
capture visibility, and endpoint success before changing detection logic.

## Prediction before the rule

| Cases | Transactions | Future project alerts | Direction |
|---|---:|---:|---|
| dev1.exe, dev2.dat, dev3 | 3 | 3 (one each) | to_client |
| neg1.exe, neg2.bin, neg3.bin, neg4.bin | 4 | 0 | — |
| neg5-upload | 1 | 0 | — |

These are future isolated-replay and live-rule expectations. No new project alert is expected
during this pre-rule capture. A failed request is not a valid negative detection control.

## What to return and what follows

Return the client output including the tag/hash, server case log, GW summary, pcap hash, and tcpdump
counters. Transfer the original pcap privately to ignored `raw/http-pe-dev.pcap` in the workspace
for local inspection. Do not add it to Git.

Then inspect the captured bodies, TCP checksums/stream reassembly, file events, and existing ET matches.
Implement SID candidate 9001002, validate with `-T`, and replay in a fresh isolated directory.
Anonymize addresses/MACs and endpoint-bearing HTTP fields consistently, preserve the test payloads,
and document transformations before publication. Extend the native runner to assert HTTP method,
URI, status, expected body sizes, and exact alert direction/counts. Keep DNS fixtures passing in CI.
Finally perform live rule loading and a fresh tagged run. Wazuh ingestion remains a separate check.
