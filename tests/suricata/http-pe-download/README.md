# HTTP PE development evidence

## Observed protocol summary

[observed-http-summary.jsonl](observed-http-summary.jsonl) preserves the user-supplied `out_pe.txt`
from the 2026-12-16 capture with run tag `h20261216131036`. It was emitted by the EVE reader,
not exported as complete EVE records. No endpoint substitution was necessary: the reader omitted
addresses, account data and flow IDs. Generated case labels and UTC timestamps are retained.

It contains eight HTTP records on `ens33`, one per case, all status 200, and eight existing ET
SID 2034635 revision 4 alerts (`ET INFO Python BaseHTTP ServerBanner`). These alerts identify
the HTTP server banner, not PE content. This is a pre-rule capture; SID 9001002 was not deployed.

No fileinfo rows appear in the supplied summary. The initial reader only used top-level `tx_id`;
it could omit file records whose transaction ID is nested in `fileinfo`. The reader now supports
both forms. The supplied output cannot establish that live file logging was disabled or absent.

Client output, server console output and tcpdump drop counters were not included in `out_pe.txt`.
Captured request/response bytes were checked separately against the server implementation.

## Local inspection and prepared fixtures

The original private pcap has 80 complete Ethernet/IPv4/TCP packets across eight flows. Local
reassembly verifies all response bodies and the exact uploaded dev1 body. HTTP methods, URLs,
MIME types, status and lengths agree with the protocol summary. All original and transformed
IPv4/TCP checksums are valid.

[fixtures.json](fixtures.json) records source provenance and expectations for the mixed, positive
and negative [anonymized pcaps](../../pcap/http-pe-download/README.md). Local assertions and body
hashes are distinct from native Suricata matching.

## Successful native fixture and regression reports

[fixture-report.json](fixture-report.json) is a byte-identical copy of the supplied `report-http.json`;
[dns-regression-report.json](dns-regression-report.json) preserves `report-dns.json` unchanged.
Both contain generated names/counts only and no account paths or original endpoint addresses.

The HTTP report records Suricata 8.0.8, successful configuration validation, and three successful
fixture checks: mixed 8 transactions / 3 alerts, positive 3 / 3, negative 5 / 0. Exact URL/count
dictionaries match the manifest. The runner records success only after successful native processes
and validation of HTTP metadata, alert SID/revision, direction, endpoints and transaction identity.

The DNS report confirms the extended runner still passes mixed 7 pairs / 3 alerts, positive 3 / 3,
and negative 4 / 0. It is also byte-identical to the earlier DNS fixture report; this preservation
records the user's supplied regression result, not an execution timestamp. These reports contain
no run timestamp or checkout hash and are lab evidence, not GitHub Actions results.

## Live verification on 2026-12-16

[live-summary.jsonl](live-summary.jsonl) preserves the 29 JSON records from the supplied
`out_pe_live.txt` unchanged in content. It is reduced output from the live EVE reader, not a full
EVE export or pcap. The reader selected run tag `h20261216141608` from `/var/log/suricata/eve.json`.
It omits endpoint addresses and flow IDs; no additional substitutions were required for publication.

Each of the eight cases has exactly one HTTP record on `ens33`, status 200 and expected body length,
method and MIME type. Three SID 9001002 revision 1 alerts match only dev1.exe, dev2.dat and dev3,
once each, direction `to_client`. All five controls have zero project alerts. The summary's counters
match the individual records. Eight ET SID 2034635 revision 4 banner alerts are distinct from these.

Nine fileinfo rows are `CLOSED` with `gaps: false` and expected sizes. The POST control has both
the 1024-byte upload and 20-byte response. File direction, magic and SHA-256 are null in the
summary; these records do not supply classification, file hashes or proof of execution.
Service reload messages and client/server console output were not included in this file.

## Pending

- Independent quality evaluation. Wazuh delivery is recorded in the
  [write-up](../../../docs/detections/http-pe-download.md#wazuh-delivery).
