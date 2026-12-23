# DNS development, replay and live evidence

## Provenance

[observed-dns-summary.jsonl](observed-dns-summary.jsonl) is an anonymized copy of the 14-line summary
supplied by the user after the development run on 2026-12-12. It was produced by the EVE reader in
[`infra/suricata/dns-dev.md`](../../../infra/suricata/dns-dev.md), not by exporting full EVE records.

Only the endpoint addresses were replaced: WS-01 is `192.0.2.10`, Kali is `192.0.2.20`.
The generated names, timestamps, directions, interface, response codes, and absent SIDs are retained.
The summary contains no packet payloads, original flow identifiers, or complete parser metadata.
It cannot be passed to Suricata as a pcap or presented as a rule replay result.

The observed run tag is `r20261212112408`. Each of the seven names has one DNS request and one
response on `ens33`, all with `NOERROR`, between `11:24:09.732869` and `11:24:09.875077` UTC.
The user also reported all seven responder replies with `rcode=0`, 14 packets captured by tcpdump,
and 0 dropped. Those capture counters have not been independently checked from a pcap file here.
Zero tcpdump drops alone is not a measurement of Suricata's packet-loss rate.

| Case marker | Checked property | Requests / responses | Expected project alert |
|---|---|---|---|
| neg1 | Ordinary labels | 1 / 1 | No |
| neg2 | Hex label length 49 | 1 / 1 | No |
| neg3 | Long name, each ordinary label length 6 | 1 / 1 | No |
| neg4 | Non-hex label length 50 | 1 / 1 | No |
| dev1 | Hex label length 50 | 1 / 1 | Yes |
| dev2 | Hex label length 63 | 1 / 1 | Yes |
| dev3 | Inner hex label length 55 | 1 / 1 | Yes |

The alert column is the prediction recorded before the rule run, not an observed detection result.
No project signature was deployed during this capture. No alert row is present in the supplied
filtered summary; this does not exclude unrelated alerts or alerts without DNS metadata elsewhere.

## Observed isolated replay

[replay-summary.json](replay-summary.json) records the later diagnostic reader output supplied as
`out3.txt`. The reader used an EVE file under the separate `dac-dns-replay.*` directory rather than
the live sensor log. The local account/output directory are omitted and endpoints use the same
placeholders as the development summary. Names, timestamps, counts, SID, revision, and direction
are preserved. This is reduced output, not a complete EVE export.

The output reports 14 DNS events, 3 alerts, 7 flows, and 1 stats record, with seven distinct request
names and seven response names. All seven request names equal those from the development run.
Exactly three SID 9001001 revision 1 alerts are present, for `dev1`, `dev2`, and `dev3`; their
timestamps equal the corresponding request timestamps. All are from client to server and marked
`to_server`. Since the total alert count is also three, the reported replay has no additional alerts
for the four negative cases or the answers.

| Case | Expected | Observed project alerts |
|---|---|---|
| neg1 | No alert | 0 |
| neg2 | No alert | 0 |
| neg3 | No alert | 0 |
| neg4 | No alert | 0 |
| dev1 | Alert | 1 |
| dev2 | Alert | 1 |
| dev3 | Alert | 1 |

This confirms native rule matching on the development capture according to the supplied replay
output. It is not an independent evaluation or evidence of live deployment. The replay exit status
and standalone `-T` output were not included in that diagnostic output.

## Original capture and anonymized fixtures

The original pcap was later received in private `raw/dns-dev.pcap`. Local inspection confirmed
14 complete packets, matching DNS names/timestamps, successful A responses, and valid IPv4/UDP
checksums. A reproducible transformation produced three
[captured fixtures with provenance](../../pcap/dns-long-hex-label/README.md). The source was not modified.

[fixtures.json](fixtures.json) records hashes, names, and alert expectations. Each pcap keeps DNS
bytes and timestamps while replacing IP/MAC endpoints and recomputing checksums. Local validation
confirmed that only the documented frame fields changed and the original endpoint identifiers are
absent. The historical original-capture summary above is separate from the native anonymized-fixture
report below.

## Native anonymized-fixture report

[fixture-report.json](fixture-report.json) preserves the reviewed report supplied by the user on
2026-12-12 after the bundle run on GW. Its parsed contents are identical to the locally supplied
`report.json`; no data substitution was required. It contains generated DNS names and counts,
without account paths, original addresses, or credential data.

The actual engine version is 8.0.8. Configuration validation succeeded, and each of the three
Suricata replay processes and EVE assertions passed. All request/response and alert dictionaries
match [fixtures.json](fixtures.json), including all four negative names being parsed without alerts.
This closes the missing standalone configuration-test and process-success evidence for the new
fixture run. It does not retroactively supply the original raw replay's console logs.

| Fixture | DNS pairs | Observed alerts | Result |
|---|---|---|---|
| dns-mixed | 7 | 3 | Pass |
| dns-positive | 3 | 3 | Pass |
| dns-negative | 4 | 0 | Pass |

## Live sensor run on 2026-12-14

[live-summary.json](live-summary.json) preserves the seven case counts and three alert records
from the [live EVE reader](../../../infra/suricata/dns-live.md#5-check-live-eve-on-gw) on GW.
The reader filtered `/var/log/suricata/eve.json` by the fresh tag `l20261214130622`.
The local `out.txt` contained generated names only in the alert records. The four control names
are represented by case counts. The reader omitted endpoint addresses and account identifiers.

Each case had one request and one response. SID 9001001 revision 1 matched `dev1`, `dev2` and
`dev3` once each on `ens33` in the `to_server` direction. All four controls had zero matches.
The counts cover alerts carrying DNS metadata for this run. The service reload log was absent
from the supplied output.

## GitHub CI

The configuration test and all three fixture replays passed in PR #18 and on `main` on 2026-12-14.
The [CI notes](../../../infra/suricata/ci.md) link to runs 41 and 42 and document the container
permissions fix after the initial failed run. The fixture report above remains the lab result.

## Pending evidence

- Independent quality evaluation (stage 6). Wazuh ingestion is recorded separately from Suricata EVE results in the
  [write-up](../../../docs/detections/dns-long-hex-label.md#wazuh-delivery).

The earlier HTTP `flow.start` year discrepancy remains unexplained. The original DNS pcap has 2026
timestamps matching the supplied DNS records, but does not explain that earlier HTTP discrepancy.
