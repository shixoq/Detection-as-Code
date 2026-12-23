---
rule_id: suricata-9001001
title: DNS Query With a Long Hexadecimal Label
attack: [T1071.004]
status: tested
---

# DNS Query With a Long Hexadecimal Label

SID 9001001 revision 1 passed isolated replay and the live check on GW. Each of the three
positive cases triggered once and all four controls stayed quiet. The [GitHub CI checks](../../infra/suricata/ci.md)
passed in PR #18 and on `main` after merging on 2026-12-14. Its alerts reach Wazuh as native rule 153001
(checked live on 2026-12-22). Independent quality evaluation remains pending.

## Hypothesis

An adversary using DNS for command and control may encode data into a query-name label. A label
of 50-63 hexadecimal characters is an observable shape that warrants investigation. The maximum
DNS label length is 63 octets; 50 is an explicit initial heuristic, not a measured baseline cutoff.
Legitimate software can produce the same shape, and a name of this form does not prove an attack.

## Data source

Suricata's parsed DNS requests, initially UDP DNS from WS-01 to a temporary responder on Kali.
The GW VM runs Suricata 8.0.8 with AF_PACKET on `ens33`. Controlled HTTP and UDP DNS exchanges on
this path were observed. The DNS development summary contains seven request/response pairs.

The rule inspects the normalized query-name buffer, not raw packet length or DNS answer
contents. Its source address scope is the configured lab `HOME_NET`, allowing both internal
and external destinations so the lab's internal DNS path is not excluded.

## Detection logic

Rule file: [`rules/suricata/dac_dns.rules`](../../rules/suricata/dac_dns.rules).
Conditions:

1. A parsed DNS request originates in the configured source scope.
2. At least one complete label consists of exactly 50-63 characters in `[0-9a-fA-F]`.
3. Label boundaries are the start/end of the name or dots; a long name with many short labels is
   not sufficient. A hexadecimal substring within a longer non-hexadecimal label is not sufficient.

`flow:to_server` restricts direction and `dns.query` selects request names. `bsize:>49` rejects
buffers shorter than the minimum possible matching label; it is not the label test itself.
`pcre:"/(?:^|[.])[0-9a-f]{50,63}(?:[.]|$)/i"` enforces label boundaries and case-insensitive hex.
The header is `$HOME_NET any -> any any`, so an internal resolver is within scope.

Priority 3 reflects a weak indicator requiring context. No rate threshold or entropy claim is
included. Native matching on the development capture is recorded below; local expression checks
were an earlier check and are not the basis of that engine result.

## ATT&CK mapping

Command and Control, T1071.004 Application Layer Protocol: DNS. This mapping describes the
hypothesis motivating the heuristic; individual matches do not establish command and control.

## How it was reproduced

The [DNS development procedure](../../infra/suricata/dns-dev.md) was run on 2026-12-12. A temporary Python responder
answers A queries in `dac.test` with a fixed documentation address and performs no upstream requests.
Development controls include a short name, a 49-character hex label, a long name built from short
labels, and a long non-hex label. Positives use 50/63-character labels and an inner 55-character label.
Only generated strings are sent; no credentials or real data are encoded into DNS.

## Result

### Development traffic before the rule

The user supplied 14 summarized EVE DNS events from the run `r20261212112408`. They show one request
and one response for each generated name on `ens33`, with `NOERROR`, from `11:24:09.732869` to
`11:24:09.875077` UTC on 2026-12-12. Each response reverses the request's endpoints.

| Case | Observed name property | DNS requests/responses | Expected alert |
|---|---|---|---|
| neg1 | Short ordinary labels | 1 / 1 | No |
| neg2 | 49-character hex label | 1 / 1 | No |
| neg3 | Long full name built from short labels | 1 / 1 | No |
| neg4 | 50-character non-hex label | 1 / 1 | No |
| dev1 | 50-character hex label | 1 / 1 | Yes |
| dev2 | 63-character hex label | 1 / 1 | Yes |
| dev3 | Inner 55-character hex label | 1 / 1 | Yes |

The alert column is a prediction, not an observed result. The original predictions were recorded
before this development capture. No project signature was loaded at that time.
The user reported seven `rcode=0` replies and tcpdump counters of 14 captured, 0 dropped.
Those counters do not establish lossless Suricata capture in general.

An anonymized [event summary and provenance](../../tests/suricata/dns-long-hex-label/README.md) are
stored in the repository. These are reduced observations, not complete EVE records or pcap fixtures.
The supplied filtered summary contains no alert rows; it does not establish the absence of all
existing rule alerts elsewhere in EVE.

### Isolated replay with SID 9001001

The diagnostic reader output subsequently supplied by the user identifies an EVE file under the
separate replay directory. It reports 14 DNS records, 3 alerts, 7 flows, and 1 stats record, with
seven distinct DNS requests and seven response names. The seven request names match the original
development run. The alert results are:

| Case | Expected project alert | Observed SID 9001001 alerts |
|---|---|---|
| neg1 | No | 0 |
| neg2 | No | 0 |
| neg3 | No | 0 |
| neg4 | No | 0 |
| dev1 | Yes | 1 |
| dev2 | Yes | 1 |
| dev3 | Yes | 1 |

All three alerts are revision 1, from the client to the responder, with `direction: to_server`.
Their timestamps are `11:24:09.833145`, `11:24:09.852697`, and `11:24:09.874708` UTC, matching the
three positive request timestamps. The total replay alert count is three, so no extra alert is
reported for a control or for the answer echoing a positive query name.

The anonymized [replay summary](../../tests/suricata/dns-long-hex-label/replay-summary.json) retains
these observations and their provenance. This validates matching on the seven development scenarios;
it is not an independent detection-rate or false-positive-rate measurement.

### Captured fixtures prepared for publication

The original pcap was subsequently received and inspected locally: 2322 bytes, 14 complete Ethernet/
IPv4/UDP packets, with seven IN/A request/response pairs. All IPv4 and UDP checksums are valid, and
the names and microsecond timestamps match the development summary. Each answer contains the fixed
test address `192.0.2.123`. The original file is retained privately and unchanged.

Three [captured fixtures](../../tests/pcap/dns-long-hex-label/README.md) were prepared by replacing
only Ethernet/IPv4 endpoints and recomputing checksums. The mixed fixture has 14 packets, the
positive subset 6, and the negative subset 8. DNS payloads, ports, timestamps, and ordering are
preserved; no original endpoint IP/MAC byte sequences remain in the published copies.

The [manifest](../../tests/suricata/dns-long-hex-label/fixtures.json) records source/output hashes
and expected names. A [native runner](../../scripts/test_suricata.py) validates the configuration,
replays each fixture, and compares DNS request/response and alert names/counts. Its checker has been
locally exercised with valid and deliberately incomplete/incorrect diagnostic records; that check
is distinct from running Suricata itself.

### Native validation of anonymized fixtures

The user ran the prepared bundle on GW and supplied the complete runner report on 2026-12-12.
It records Suricata 8.0.8, successful isolated `suricata -T`, and success for all three anonymized
fixture replays. The runner requires zero process exit status and exact DNS/alert assertions
before marking a check successful.

| Fixture | Parsed DNS pairs | Observed project alerts | Result |
|---|---|---|---|
| Mixed | 7 | 3 | Pass |
| Positive | 3 | 3 | Pass |
| Negative | 4 | 0 | Pass |

The [reviewed report](../../tests/suricata/dns-long-hex-label/fixture-report.json) matches the
fixture manifest's names and counts. It supplies the configuration-test and replay process-success
record that was absent from the earlier diagnostic summary. The
[procedure](../../infra/suricata/fixture-replay.md) allows the same checks to be repeated.

### Live DNS verification on GW

The [preflight](../../infra/suricata/dns-live.md) found no existing SID 9001001 in the inspected
rule trees. The full configuration check passed on 2026-12-14. The seven development cases were
then repeated with a fresh tag, `l20261214130622`. The [live EVE summary](../../tests/suricata/dns-long-hex-label/live-summary.json)
matches the prediction for every case.

| Cases | Requests | Responses | Expected alerts | Observed alerts |
|---|---:|---:|---:|---:|
| neg1–neg4 | 4 | 4 | 0 | 0 |
| dev1–dev3 | 3 | 3 | 3 | 3 |

Each case had one request and one response. Each positive produced one SID 9001001 revision 1
alert on `ens33` with direction `to_server`. The live reader counted only alerts with DNS metadata
for this tag. Reusing the development cases confirms live behavior on those inputs. Independent
quality evaluation is scheduled for stage 6.

The supplied output contains no service reload messages. GW had no Wazuh agent at the time of
this check; delivery to the manager is verified in the next section.

### Wazuh delivery

On 2026-12-21 a Wazuh agent 4.14.7 (name `GW`) was installed on GW with a JSON `localfile` entry for
`/var/log/suricata/eve.json`. The manager received the three alerts of a fresh run (tag
`l20261221134537`) with decoder `json`. The parent was the built-in rule 86601, and the final alert was
the lab's own rule 100005 (level 5, any Suricata alert of severity 3). The project rule
[153001](../../rules/wazuh/dac_network.xml) (level 8) is another child of 86601 that selects
`alert.signature_id` 9001001, so it does not depend on 100005.

`wazuh-logtest` on the [positive sample](../../tests/wazuh/dns-long-hex-label-positive.jsonl) (a real EVE alert
from that run) fired 153001. On the [negative sample](../../tests/wazuh/dns-long-hex-label-negative.jsonl) (the same
event with the SID replaced by 2013504, a synthetic control) only 100005 fired. A fresh live run on
2026-12-22 (tag `l20261222133036`) produced exactly three alerts with SID 9001001 in `alerts.json` since
2026-12-21 14:00 UTC, all rule 153001, level 8, agent `GW`. Rule 153001 replaced 100005 as the final alert
although both are children of 86601; this matches the higher-level-wins observation in
[ADR 0002](../../docs/adr/0002-wazuh-rule-id-block.md) but was not tested with the levels reversed.

## False positives and exclusions

Possible legitimate sources include tracking identifiers, CDN/cache keys, security product telemetry,
and other generated hostnames. These are hypotheses, not false positives measured in this lab.
No exclusions are defined yet. Evaluate representative ordinary activity before tuning exclusions;
the broader independent baseline evaluation remains part of stage 6.

Observed in the lab so far: none of the four negative controls triggered in replay or live runs. The controls
were designed together with the rule, so this says nothing about the false-positive rate on ordinary traffic.

## Limitations

- The first scenarios use UDP DNS only. DNS over TCP needs a separate scenario before claiming coverage.
- Encrypted DNS is outside the demonstrated visibility of the plaintext parser.
- Base32, non-hex encodings, shorter labels, and low-volume tunnels outside this shape can be missed.
- Legitimate hex labels can match, including names of only repeated characters; this is not an entropy detector.
- Capture loss, parser settings, and address scope can prevent a match before the label logic is evaluated.
- Multiple questions, compression variants, and network fragmentation are not exercised by the first responder.

## Analyst actions

Identify the client, resolver, queried domain, frequency, and other names from the same client.
Look for endpoint process context, related connections, and a known administrative or software
explanation. Do not treat the label shape alone as proof of exfiltration or an automatic blocking decision.

## References

- https://attack.mitre.org/techniques/T1071/004/
- https://www.rfc-editor.org/rfc/rfc1035
- https://docs.suricata.io/en/suricata-8.0.8/rules/dns-keywords.html
- https://docs.suricata.io/en/suricata-8.0.8/rules/payload-keywords.html
