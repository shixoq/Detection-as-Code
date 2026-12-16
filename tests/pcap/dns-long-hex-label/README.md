# Captured DNS fixtures

These pcaps are derived from the actual WS-01-to-Kali development capture on 2026-12-12.
They are anonymized captured traffic, not newly generated or synthetic packet sequences.

| Fixture | Packets | DNS pairs | Expected SID 9001001 alerts |
|---|---|---|---|
| `mixed.pcap` | 14 | All seven cases | 3: dev1, dev2, dev3 |
| `positive.pcap` | 6 | dev1, dev2, dev3 | 3 |
| `negative.pcap` | 8 | neg1, neg2, neg3, neg4 | 0 |

The negative fixture includes complete, valid DNS requests and responses. It is not an empty capture.
The two subsets partition the mixed capture; they are not independent evaluation data.

## Source and transformation

Original file: `raw/dns-dev.pcap`, 2322 bytes, 14 complete Ethernet/IPv4/UDP packets.
SHA-256: `4f5ab9748a504190a7998692e21a99c9207e732475940c92eddd518728c86a49`.
The original is excluded from Git and was not modified during preparation.

Inspection confirmed seven single-question IN/A requests and seven successful answers. All input
IPv4 and nonzero UDP checksums were valid. Each response matches its request's endpoint tuple,
DNS transaction ID, and name, and contains the test A address `192.0.2.123`.
The seven names and timestamps match the recorded development observations and replay alerts.

The transformation changes:

- Client IPv4 to `192.0.2.10`, server IPv4 to `192.0.2.20`.
- Client Ethernet address to `02:00:00:00:00:10`, server to `02:00:00:00:00:20`.
- IPv4 and UDP checksums, recomputed for the new addresses.

DNS bytes, ports, transaction IDs, packet lengths, order, timestamps, and the pcap global header
are preserved. The existing A answer already uses a documentation address. Labels contain only the
generated development strings and `dac.test` names. No unknown DNS records or trailing data were found.
Review verified that the original endpoint IP/MAC byte sequences are absent from all three artifacts.

The preparation is reproducible from the private original:

```bash
python scripts/prepare_dns_fixtures.py raw/dns-dev.pcap
```

The script accepts only the reviewed capture shape and verifies names against the recorded summary.
It refuses to overwrite different existing artifacts. It does not anonymize arbitrary network captures.
Hashes, expected names, and alert expectations are in the
[fixture manifest](../../suricata/dns-long-hex-label/fixtures.json).

## Replay status

The original capture produced the expected three alerts in the supplied native Suricata 8.0.8
replay summary. Local structural checks on the anonymized files passed, including packet/payload
preservation and checksums. The subsequent native run on GW also passed for all three anonymized
fixtures and the isolated configuration, on Suricata 8.0.8. The
[fixture report](../../suricata/dns-long-hex-label/fixture-report.json) records the expected 3/3/0
alerts and complete DNS pairs. The [live check](../../../infra/suricata/dns-live.md) and
[GitHub CI checks](../../../infra/suricata/ci.md) passed on 2026-12-14.

Use the [automated fixture procedure](../../../infra/suricata/fixture-replay.md). Its separate
configuration uses `HOME_NET: "[192.0.2.0/24]"`, matching the anonymized endpoints. The lab service's
original address scope does not match these documentation addresses and must not be reused without
an explicit override. The procedure leaves the live sensor's configuration unchanged.
