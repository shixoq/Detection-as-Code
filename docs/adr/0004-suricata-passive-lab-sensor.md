# ADR 0004. Suricata on the existing passive lab sensor

Status: accepted
Date: 2026-12-12

## Context

Stage 4 needs DNS and HTTP detections, captured development traffic, pcap replay, and CI validation.
The lab already has a VM called GW with Suricata 8.0.8. Its current inventory shows one IPv4
interface, `ens33`, in the shared lab subnet, with the VMware gateway as its default route.
The older portfolio diagram showing GW between two routed subnets does not describe a verified
current capture topology.

The process runs with `--af-packet -c /etc/suricata/suricata.yaml`, as user/group `suricata`.
`HOME_NET` contains the lab subnet and `EXTERNAL_NET` is its complement. Rules are under
`/var/lib/suricata/rules`. Protocol and alert events are written to `/var/log/suricata/eve.json`.

A controlled request from WS-01 to a temporary HTTP endpoint on Kali was observed in GW's EVE log
on `ens33`. GW was neither endpoint. The HTTP event contains the exact probe path and User-Agent,
a `200` status, and the 18-byte response length. An existing Emerging Threats informational rule
also matched the Python server banner. The procedure and result are in
[`infra/suricata/check-visibility.md`](../../infra/suricata/check-visibility.md).

## Decision

1. Use the existing GW VM as the passive Suricata sensor for stage 4. No new sensor or routing
   change is needed for the demonstrated WS-01-to-Kali path.
2. Generate development traffic between lab VMs, initially WS-01 as client and Kali as a temporary
   DNS/HTTP server. Confirm DNS visibility separately; HTTP success does not establish UDP visibility.
3. Capture only the selected development flows on GW. Keep raw captures outside Git and add
   reviewed, anonymized pcaps with provenance for reproducible offline tests.
4. Use `alert` signatures. This stage does not add blocking or change existing third-party rules.
5. Include internal lab exchanges explicitly when choosing rule header addresses. A source in
   `$HOME_NET` can use either an internal or external resolver/server; `$EXTERNAL_NET` alone as a
   destination would exclude this development path. Do not change the sensor's global variables
   simply to make the new signatures fire.
6. Use Suricata 8.0.8 as the initial compatibility target. Select and verify a pinned CI image
   before adding its checks; do not assume the image tag or paths from the version number alone.
7. Record Suricata EVE results first and Wazuh ingestion results separately. The latter was verified
   on 2026-12-22 for both detections (see the write-ups).

## Consequences

- The existing sensor provides a verified starting point without consuming the Linux server's
  resources or altering its networking.
- The VM's name GW does not imply that it routes the observed traffic. The virtual-switch
  mechanism that delivers packet copies to it is not yet documented.
- `HOME_NET` is a rule address variable, not a packet mirroring configuration.
- One observed HTTP exchange does not prove lossless monitoring of the entire subnet. Other paths,
  encrypted traffic, protocol visibility, and packet loss require their own evidence.
- Live runs may produce existing ET alerts unrelated to the project's signature. Attribute each
  alert by its SID and revision, and use an isolated rule set for reproducible pcap tests.
- Clock consistency needs attention: the supplied HTTP alert has a 2026 event timestamp but a 2025
  `flow.start`. Preserve that discrepancy as unverified rather than treating it as a year-long flow.

## When to revisit

- If a required lab path is not visible, inspect virtual-network delivery and capture settings.
- If packet loss, one-sided streams, or checksum offload affects the captured development traffic.
- If the lab engine changes or CI cannot provide a compatible, reproducible runtime.
- If the project later needs visibility beyond this lab or continuous network monitoring.
