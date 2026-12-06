# ADR 0003. AdGuard Home, Samba and Nextcloud are not part of the project

Status: accepted
Date: 2026-12-05

## Context

The first version of the project plan listed home services for the server: AdGuard Home (a DNS filter), Samba and
possibly Nextcloud. They had two purposes: to produce logs for detections (the DNS query log of AdGuard Home) and to
put a realistic load on the server for the resource log (`docs/capacity.md`).

The server is a home machine with 8 GB of RAM. At idle, with the Wazuh agent, auditd, fail2ban, Tailscale and Docker,
it uses about 700 MiB and has 6.3 GiB available (measured on 2026-12-05).

Observations that led to this decision:

- The owner has no practical need for DNS filtering at home. AdGuard Home works at the DNS level and does not remove
  advertising that is served from the same domains as the content (video platforms, social networks).
- The server is not meant to run all the time, and a DNS service on a machine that is often off must not be used by the
  home devices, because they would lose name resolution whenever it is off. A service nobody uses produces no logs.
- If home devices did use it, the query log would hold real domains of the household. Samples for a public repository
  would need heavy anonymization, which is not worth the effort.
- The detections that these services were meant to feed have safer sources in the lab: Sysmon event 22 (DNS queries of
  the Windows lab VM), Suricata on lab traffic (stage 4), and the server logs that already reach Wazuh (SSH through
  the systemd journal and auditd).

## Decision

1. AdGuard Home, Samba and Nextcloud are removed from the plan and are not installed.
2. Stage 3 builds its Linux detections on the existing server logs (SSH, auditd). A DNS detection based on Sysmon
   event 22 is optional, and the network DNS detection stays in stage 4 with Suricata.
3. The resource log keeps the measurements taken so far. No new service is added to the server for the sake of load.

## Consequences

- The server stays small and is allowed to be off: Wazuh agents buffer events (see ADR 0001).
- There is no "home service" scenario in the project. The repository documents detections on logs of the server
  itself, which is the part that is relevant to the topic of the project.
- If a service is added later for a real need, it goes through the same cycle: a measurement before and after in
  `docs/capacity.md`, ports bound to specific addresses (Docker bypasses `ufw` for published ports), and an
  anonymization review before any of its logs become samples.

## Not verified

- The preparation for installing AdGuard Home (compose file, pinned image version `v1.0.0`) was made but never
  deployed and is not part of the repository. Whether the image tag exists was not checked.
