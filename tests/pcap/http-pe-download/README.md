# Captured HTTP PE fixtures

These are anonymized captures of the eight development scenarios from
[http-pe-dev.md](../../../infra/suricata/http-pe-dev.md), run on 2026-12-16. They are captured
traffic, not packet streams generated from scratch. Native `-T` and all three replays passed on
GW with the corrected HTTP checker. The [reviewed report](../../suricata/http-pe-download/fixture-report.json)
matches the predicted alerts below.

| Fixture | Packets | HTTP transactions | Expected SID 9001002 alerts |
|---|---:|---:|---:|
| mixed.pcap | 80 | 8 | 3 |
| positive.pcap | 30 | 3 | 3 |
| negative.pcap | 50 | 5 | 0 |

The private source is 15691 bytes, SHA-256
`3ef7373c015b67067bc21152c50ad629a232c7d1e5526cd6f863e2966a020e08`.
All 80 packets have valid IPv4/TCP checksums. Each of the eight flows has both sides of the
handshake and FIN exchange. Local reassembly found no payload gaps, overlaps or retransmissions;
each request and response matches the declared server fixture. This does not measure capture
loss outside these transactions or the running sensor's packet-loss rate.

## Transformation

[prepare_http_pe_fixtures.py](../../../scripts/prepare_http_pe_fixtures.py) replaces Ethernet/IP
endpoints with locally administered MACs and documentation addresses (`192.0.2.10` for WS-01,
`192.0.2.20` for Kali). The HTTP Host becomes `192.0.2.20:8008` with trailing whitespace padding
to preserve its byte length. TCP sequence numbers and packet lengths therefore remain unchanged.
IPv4/TCP checksums are recomputed. Request and response bodies, timestamps, HTTP URLs, ports,
TCP options, Ethernet padding and packet ordering are preserved.

The strict reader verifies expected headers and bodies, reparses checksums and reassembles output
streams, and checks for the original IP/MAC byte sequences and Host header. It rejects other
traffic and refuses to overwrite different output files. It is not a general TCP anonymizer.

The generated PE32+ content is the project's own structural fixture, with no imports and a
three-byte return stub. It is not a third-party program; execution is not part of the test.

Reproduce from the private source, only when available:

```bash
python scripts/prepare_http_pe_fixtures.py raw/http-pe-dev.pcap
```

The [manifest](../../suricata/http-pe-download/fixtures.json) records hashes, expected HTTP metadata,
payload hashes and predicted alerts. These are inputs to the
[native replay procedure](../../../infra/suricata/http-pe-replay.md); the separate report records
the observed engine result.
