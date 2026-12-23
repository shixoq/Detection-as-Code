# Suricata lab preparation

Stage 4 covers two network detections: an unusual DNS query-name pattern and PE file downloads
over plaintext HTTP. Each detection needs a hypothesis, a native Suricata rule, positive and negative
pcaps, replay results, a write-up, and a CI configuration check.

## Sensor and capture point

The existing GW VM serves as a passive sensor. The security portfolio describes GW as a Linux gateway
with Suricata and Zeek between two lab subnets. The inventory reported on 2026-12-12 confirms an
installed Suricata 8.0.8, an active service, and an approximately 67 MB EVE file. The supplied IPv4
inventory shows one interface and one connected subnet with a default route. It does not establish
that the VM still routes between the two subnets shown in the portfolio.

The subsequent inventory supplied on the same date confirms these settings:

- The process uses `--af-packet -c /etc/suricata/suricata.yaml` and runs as user/group `suricata`.
- The configuration contains an `ens33` capture entry, a lab `/24` for `HOME_NET`, and
  `EXTERNAL_NET: "!$HOME_NET"`. Confirm the entry's section if troubleshooting is needed; interface
  entries in other capture sections do not automatically apply to AF_PACKET.
- The active list contains `suricata.rules` under `/var/lib/suricata/rules`. The supplied preflight
  shows no active includes, and SID 9001001 was not found in the inspected rule/config trees.
- The last 200 EVE records include DNS, HTTP, alerts, flows, and other protocol events. The last
  reported timestamp was `2026-12-12T10:54:59.077773+0000`.

The later controlled WS-01-to-Kali HTTP probe was observed in EVE on `ens33`, with HTTP status 200
and the exact marker and User-Agent. This confirms passive inspection of that path between two other
VMs. It does not establish full subnet coverage, UDP visibility, or packet-loss characteristics.
The [packet visibility procedure and result](check-visibility.md) record the evidence and a timestamp
discrepancy in the supplied alert. The placement decision is in
[ADR 0004](../../docs/adr/0004-suricata-passive-lab-sensor.md).

Use a lab client and a lab server whose traffic crosses the selected capture interface. Two VMs in
the same subnet can communicate without passing through GW; a running sensor alone does not prove
that it sees their traffic. Verify the route and then confirm packets at the capture point.
VMware promiscuous mode alone is not evidence that unrelated switched unicast traffic is visible.

`HOME_NET` defines an address variable used by rule headers; it does not configure packet mirroring
or make the virtual switch deliver every packet in that subnet. A single-interface passive sensor
can inspect copies of traffic delivered to it, without acting as a router. With `EXTERNAL_NET` set
to the complement of `HOME_NET`, a rule from `$HOME_NET` to `$EXTERNAL_NET` excludes exchanges where
both peers are inside the lab subnet. Check protocol events to establish visibility, then choose
the new rules' address scope explicitly. Do not change these variables globally just to make a test alert.

The first development path is WS-01 to a lab-controlled server on Kali, with GW observing.
The [DNS development procedure](dns-dev.md) produced seven observed UDP DNS request/response pairs
on `ens33`. The user reported 14 packets captured and 0 dropped. The reviewed summary and predictions
are kept with the [evidence provenance](../../tests/suricata/dns-long-hex-label/README.md).
The candidate DNS signature produced the predicted three alerts in the supplied isolated replay
summary, with no alerts for the four controls or answers. See [dns-replay.md](dns-replay.md) for
the procedure and result. The original pcap has been reviewed and anonymized fixtures are prepared.
Native configuration validation and all three anonymized fixture replays passed on GW; see
[fixture-replay.md](fixture-replay.md). The [CI job](ci.md) passed in PR #18 and on `main` on
2026-12-14. The [live check](dns-live.md) on 2026-12-14 produced one SID 9001001 alert per
positive case and zero for all four controls. See the [live EVE summary](../../tests/suricata/dns-long-hex-label/live-summary.json).
GW runs a Wazuh agent (since 2026-12-21) that ships EVE to the manager; SID 9001001 and 9001002 alerts arrive
as native rules 153001 and 153002 (see the write-ups). The agent ships alerts regardless of whether the
sensor itself is an attack target.
GW-originated requests remain a troubleshooting control if a different path is not visible.
No network changes have been made for this setup.

The second [detection](../../docs/detections/http-pe-download.md) inspects PE header markers in HTTP
responses, replacing the User-Agent proposal. The capture was inspected and all three
[isolated replays](http-pe-replay.md) passed on GW, with 3/3/0 alerts. The extended runner also
passed DNS regressions. [Live verification](http-pe-live.md) passed all eight cases on 2026-12-16,
with three project alerts and zero on five controls. HTTP coverage passed in GitHub CI on 2026-12-16.
A PE transfer alone does not establish malicious activity.

## Initial inventory

Run these commands on GW in Bash. They inspect the current installation without changing its
configuration or restarting a service.

```bash
suricata -V
ip -br -4 address
ip -4 route
systemctl show suricata -p ActiveState -p SubState -p ExecStart --no-pager
ps -ww -C suricata -o args=
sudo grep -nF -e 'HOME_NET:' -e 'EXTERNAL_NET:' -e 'interface:' -e 'rule-files:' /etc/suricata/suricata.yaml
sudo grep -nF -e 'default-rule-path:' -e 'default-log-dir:' -e 'eve-log:' -e 'filename:' -e '- dns' -e '- http' /etc/suricata/suricata.yaml
sudo ls -lh /var/log/suricata/eve*.json
```

Record:

- Installed Suricata version, service state, and launch arguments, including the configuration path.
- Interface addresses and routes, and the intended client/server subnets.
- Configured capture interfaces, `HOME_NET`, `EXTERNAL_NET`, and rule/log locations.
- Whether an EVE file exists. File existence does not establish that current test traffic reaches it.

The file paths above are conventional package defaults. If the service uses a different configuration
or output path, inspect the actual paths before continuing. If the command or service is missing,
establish how Suricata was installed, including whether it runs in a container, before using package commands.
Do not infer active interfaces from commented or unused configuration sections.

Use fixed-string `grep -F` for this inventory to avoid bracket expressions when copying commands.
The file search includes commented lines and shows configuration on disk; compare it with the actual
process arguments, including any configuration path or interface overrides.

Summarize recent event types without printing DNS names, URLs, or payloads:

```bash
sudo tail -n 200 /var/log/suricata/eve.json | python3 -c '
import collections
import json
import sys

counts = collections.Counter()
timestamps = []
interfaces = set()
for line in sys.stdin:
    try:
        event = json.loads(line)
    except ValueError:
        continue
    counts[event.get("event_type", "unknown")] += 1
    if event.get("timestamp"):
        timestamps.append(event["timestamp"])
    if event.get("in_iface"):
        interfaces.add(event["in_iface"])
print("event types:", dict(counts))
print("interfaces:", sorted(interfaces))
print("first/last:", timestamps[0] if timestamps else None, timestamps[-1] if timestamps else None)
'
```

Adapt the input filename if the active EVE logger uses another path or threaded files. This is a
sample of the last 200 lines, not a measurement of all observed traffic or proof of a live test.

## Development sequence

1. Confirm the sensor version and capture point. Record the final placement decision in an ADR.
2. Inspect the active protocol parsers and EVE settings for alerts, DNS, and HTTP. Verify whether the
   Wazuh agent collects this sensor's EVE file and which alerts reach the manager.
3. Define the first detection hypothesis and controls before writing its rule. A long DNS label is
   an indicator to investigate, not proof of tunneling. A PE response-body match identifies header
   markers, not maliciousness or execution on the client.
4. Generate harmless development traffic between lab VMs and capture only the relevant flows.
   Use lab-only DNS names and an HTTP endpoint with no credentials or personal traffic.
5. Inspect the captured events and compare existing signatures before adding a project rule.
   Select a free Suricata SID and record its mapping to the write-up. Suricata SIDs and Wazuh rule
   IDs are separate namespaces; check collisions in the sensor's loaded rule set.
6. Test the rule with the confirmed engine version, replay positive and negative pcaps, and inspect
   EVE alerts by SID. Capture failures and cases outside the declared scope as well as successful matches.
7. Repeat on the live sensor and record the observed EVE result; record any Wazuh alert separately.
8. Add the rule, anonymized fixtures, provenance, write-up, and reproducible checks in one reviewed change.
   Pin the CI engine image/version and record the limits of any difference from the lab engine.

## Inspection and test boundaries

- `dns.query` inspects the parsed query name; `http.user_agent` inspects the parsed HTTP header.
  Choose syntax supported by the verified engine version.
- The first development scenarios use visible DNS and plaintext HTTP. Encrypted DNS and HTTP over
  TLS require different visibility and are not established by these tests.
- `suricata -T` validates configuration and rule loading. It does not demonstrate a detection.
- `suricata -r` reads a pcap offline. In an isolated replay, `-S` loads only the specified rule file,
  while `-s` adds rules to those in the configuration. Use a separate output directory for each run
  so stale or live EVE records cannot be mistaken for replay results.
- A negative replay must still contain the intended, successfully parsed protocol traffic. An empty
  or unparsed capture that produces no alert is not a useful negative control.
- Keep raw captures outside Git. Store reviewed pcaps under `tests/pcap/`, with captured versus
  synthetic provenance stated explicitly and addresses/names anonymized consistently.
- Use `alert` rules. The project observes and reports; it does not introduce automatic blocking.

## References

- [Suricata command line options](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html)
- [DNS rule keywords](https://docs.suricata.io/en/suricata-8.0.8/rules/dns-keywords.html)
- [HTTP rule keywords](https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html)
- [EVE output configuration](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-output.html)

These links match the reported lab engine version. Select and verify a pinned CI engine image before
implementing its checks, and document any difference from the lab version.
