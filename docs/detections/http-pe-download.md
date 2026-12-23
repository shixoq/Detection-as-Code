---
rule_id: suricata-9001002
title: PE File Download Over Plaintext HTTP
attack: [T1105]
status: tested
---

# PE File Download Over Plaintext HTTP

Status: development traffic inspected; native configuration validation and all three anonymized
fixture replays and all eight live cases passed on GW. The HTTP replay and DNS regression passed
in GitHub CI on 2026-12-16. Its alerts reach Wazuh as native rule 153002 (checked live on 2026-12-22).
Independent quality evaluation remains pending. SID 9001002 revision 1 is loaded on the lab sensor.
This replaces the proposed User-Agent indicator in stage 4.

## Hypothesis

An adversary may transfer a Windows tool into an environment over HTTP. A response body containing
PE header markers is an observable transfer worth reviewing, regardless of URL suffix or MIME type.
Legitimate installers and software updates have the same structure. The signal does not establish
maliciousness, execution on the endpoint, or a successful compromise.

## Data source

Suricata 8.0.8 HTTP/1 response bodies, initially from a temporary Kali endpoint to WS-01 while GW
observes `ens33`. The eight development HTTP transactions were visible in live EVE. Native matching
on the captured bodies was verified separately through isolated replay.

## Detection logic

Rule: [dac_http.rules](../../rules/suricata/dac_http.rules), SID 9001002 revision 1.

Inspect an established HTTP flow in the response (`to_client`) direction, with a destination in
`HOME_NET`. Allow an internal source so the Kali-to-WS-01 lab exchange remains in scope.

1. The response body starts with `MZ`.
2. The little-endian 32-bit value at offset `0x3c` (`e_lfanew`) identifies the PE signature position.
3. The four bytes at that position are `PE\0\0`.

`file.data` selects the body and `content:"MZ"; startswith` anchors the DOS marker at its start.
`byte_jump:4,60,little,from_beginning` reads `e_lfanew` and moves to that absolute body offset.
`content:"PE|00 00|"; distance:0; within:4` requires the signature exactly at that position. An `.exe`
suffix, a claimed MIME type, an arbitrary `MZ` substring, or a PE signature at a fixed offset is
insufficient. The rule will recognize header structure, not validate every PE field. The fixture's
COFF and optional headers allow local structural inspection but are not additional alert conditions.
No file storage or blocking is required. Native `-T` and replay results are recorded below.

## ATT&CK mapping

Command and Control, T1105 Ingress Tool Transfer. The lab exercises the transfer shape using two
internal endpoints; it does not establish an external attacker or identify the transferred program.

## How to reproduce

Follow [the HTTP development capture](../../infra/suricata/http-pe-dev.md). The temporary
[server](../../infra/suricata/lab_http_pe_server.py) generates its own small PE32+ image with one
`.text` section, no imports, and `xor eax, eax; ret` as its entire code. It serves fixed cases in
memory without accessing a document root or the Internet. No Microsoft executable or malware is used.
The image is a structural fixture; Windows loader compatibility and execution are not tested.
The client saves it under a `.bin` name and uploads it only for the direction control.

| Case | Body / transport property | Expected project alert |
|---|---|---|
| dev1.exe | PE headers, octet-stream MIME | One, response direction |
| dev2.dat | Same PE bytes, text/plain MIME | One, response direction |
| dev3 | PE signature at 0xc0 instead of 0x80, no suffix | One, response direction |
| neg1.exe | Plain text with an executable-looking name and binary MIME | None |
| neg2.bin | MZ prefix without a PE signature | None |
| neg3.bin | PE signature exists but e_lfanew points elsewhere | None |
| neg4.bin | PE signature at the declared offset, without MZ | None |
| neg5-upload | POST containing dev1 bytes; response is plain text | None |

## Result

The user supplied a pcap and reduced live EVE output from `h20261216131036` on 2026-12-16.
The [preserved summary](../../tests/suricata/http-pe-download/README.md) reports one HTTP event per
case on `ens33`, all status 200, with the expected methods, lengths and MIME types. Eight existing
ET SID 2034635 rev 4 alerts identify the Python server banner; these do not detect PE transfers.
The supplied summary contains no fileinfo rows; its reader limitations are documented with it.

Local inspection of the 15691-byte source found 80 complete packets and eight TCP flows with valid
IPv4/TCP checksums. Reassembled response bodies match the generated fixtures, and the POST body
equals dev1. Three [anonymized fixtures](../../tests/pcap/http-pe-download/README.md) preserve the
bodies and TCP stream lengths. The [manifest](../../tests/suricata/http-pe-download/fixtures.json)
records hashes and expected transactions. The table above records the original matching predictions.

The extended [native runner](../../scripts/test_suricata.py) checks exact HTTP transaction metadata
and per-transaction alert identity, direction and counts. Locally exercised checker assertions do
not establish Suricata behavior. The first supplied report showed configuration validation passed, followed by failure
in the checker. The checker required `app_proto` on HTTP records even though the 8.0.8 HTTP logger
omits it; that assumption was corrected before the successful run.

### Native replay after the checker correction

The user supplied complete HTTP and DNS runner reports. Both record engine version 8.0.8,
`configuration_valid: true` and success for all three fixtures. The reviewed
[HTTP report](../../tests/suricata/http-pe-download/fixture-report.json) matches every expected URL
and alert count in the manifest:

| Fixture | Parsed HTTP transactions | SID 9001002 alerts | Result |
|---|---:|---:|---|
| Mixed | 8 | 3 | Pass |
| Positive | 3 | 3 | Pass |
| Negative | 5 | 0 | Pass |

Only dev1.exe, dev2.dat and dev3 triggered, once each. The checker requires revision 1 and
server-to-client endpoints with direction `to_client`, correlated to the expected transaction.
The POST upload and all four other controls were parsed without a project alert. Process success
and all assertions are required before the runner records success.

The [DNS regression report](../../tests/suricata/http-pe-download/dns-regression-report.json) also
matches the unchanged DNS manifest: 7/3/4 DNS pairs and 3/3/0 alerts. These are lab results on the
development fixtures. They are not independent quality metrics; GitHub CI is recorded in [ci.md](../../infra/suricata/ci.md).

### Live verification on 2026-12-16

After a preflight with no reported SID collision and a successful full configuration test, the
eight cases were repeated with fresh tag `h20261216141608`. The
[preserved live summary](../../tests/suricata/http-pe-download/live-summary.jsonl) contains one
HTTP record per case on `ens33`, all status 200, with the expected method, length and MIME type.

| Cases | HTTP transactions | SID 9001002 alerts |
|---|---:|---:|
| dev1.exe, dev2.dat, dev3 | 3 | 3 (one each) |
| neg1.exe through neg5-upload | 5 | 0 |

All three project alerts have revision 1 and direction `to_client` on `ens33`. Eight separate
ET SID 2034635 alerts identify the server banner. Nine fileinfo records have state `CLOSED`,
`gaps: false` and expected sizes: one per GET response and two for the POST request/response.
Their `magic` and `sha256` values are null, so no file classification or hash verification is
claimed from those records. Fileinfo direction is also null in the supplied summary.

The output contains no service reload messages or full endpoint tuples. It establishes local
matching for the tagged development cases. Independent quality evaluation remains pending.

### Wazuh delivery

The Wazuh agent on GW (4.14.7, name `GW`, installed on 2026-12-21, JSON `localfile` entry for
`/var/log/suricata/eve.json`) ships the sensor's EVE to the manager. The project rule
[153002](../../rules/wazuh/dac_network.xml) (level 10) is a child of the built-in rule 86601 that selects
`alert.signature_id` 9001002.

`wazuh-logtest` on the [positive sample](../../tests/wazuh/http-pe-download-positive.jsonl) (the real EVE alert for
`/dac-pe/h20261216141608/dev3`) fired 153002. On the [negative sample](../../tests/wazuh/http-pe-download-negative.jsonl)
(the same event with the SID replaced by 2013504, a synthetic control) only the lab's rule 100005 fired. A fresh live
run on 2026-12-22 (tag `h20261222133152`) produced exactly three alerts with SID 9001002 in `alerts.json` since
2026-12-21 14:00 UTC, all rule 153002, level 10, agent `GW`. The separate ET 2034635 server-banner alerts are
not matched by 153002.

## False positives and exclusions

Legitimate HTTP distribution of Windows applications, packages, and updates can match. No baseline
or false-positive rate has been measured. No exclusions yet; assess actual sources and destinations
before proposing allowlists. A correctly detected authorized download is a benign match for this
triage signal and must not be counted as evidence of an attack.

Observed in the lab so far: none of the five negative controls triggered in replay or live runs. The controls
were designed together with the rule, so this says nothing about the false-positive rate on ordinary traffic.

## Limitations

- HTTPS without decryption and HTTP/2 or HTTP/3 are outside the initial demonstrated scope.
- Header markers do not establish that a file is loadable, malicious, saved, or executed.
- Body inspection limits, missing packets, stream gaps, and partial transfers can prevent matching.
- Compression, chunked transfer, ranges, redirects, large bodies, and fragmented delivery need
  separate scenarios before claiming coverage. The first server uses complete Content-Length bodies.
- This does not detect script downloads, ELF, archives, or every possible tool transfer.

## Analyst actions

Identify the client and download source, correlate with endpoint process/file events, and check the
file hash, signature, software deployment context, and related connections. Review existing ET
alerts by SID separately. Do not infer execution from a network transfer alone.

## References

- https://attack.mitre.org/techniques/T1105/
- https://docs.suricata.io/en/suricata-8.0.8/rules/file-keywords.html
- https://docs.suricata.io/en/suricata-8.0.8/rules/payload-keywords.html
- https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
