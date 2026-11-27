# ADR 0001. Wazuh all-in-one in a VM on the main PC, the server connects as an agent

Status: accepted
Date: 2026-11-28

## Context

The initial design split Wazuh into two parts: the manager on the home server (Ubuntu Server, 8 GB RAM, running 24/7)
and the indexer and dashboard in a VM on the main PC. The point of the split was that rules keep firing and alerts keep
accumulating while the VM with the indexer is powered off.

The actual situation at the end of the base setup:

- Wazuh is already installed in a VMware VM on the main PC as an all-in-one deployment: manager, indexer and dashboard
  on one Linux server with 6 GB RAM and a NAT network adapter. Version 4.14.7.
- The server is reachable over Tailscale and runs the Wazuh agent, auditd, fail2ban and Docker.
- A VM on a NAT adapter is not reachable from the LAN, and the server cannot reach it directly.

## Decision

1. Wazuh stays entirely in the VM (all-in-one). The manager is not moved to the server.
2. The server is connected to the manager as a regular agent. The agent version matches the manager version (4.14.7),
   and the package is held (`apt-mark hold`) so that an upgrade cannot raise it above the manager.
3. The server reaches the manager over Tailscale installed inside the VM: the agent points at the VM's tailnet address
   and uses ports 1514 (events) and 1515 (enrollment). No NAT port forwarding and no bridged adapter are needed.
4. Lab VMs sit in the same VMware NAT network as the Wazuh VM and connect to the manager through its internal address.
5. Server logs are collected by the agent: the systemd journal (SSH and fail2ban) through a `localfile` entry with the
   `journald` format, and auditd (`/var/log/audit/audit.log`) with rules from `/etc/audit/rules.d/`.

## Options considered

| Option | Outcome |
|---|---|
| Manager on the server, indexer and dashboard in the VM (initial design) | Rejected: adds a distributed installation (certificates, Filebeat, version matching) with no benefit for the main goal, because rules are written and tested while the VM is running |
| Everything on the server | Rejected: the indexer needs at least 4 GB of RAM, and the server has 8 GB shared with other services |
| Everything in the VM, the server as an agent | Accepted |
| Server-to-VM connectivity through NAT port forwarding or a bridged adapter | Rejected in favor of Tailscale inside the VM: independent of the VMware and router configuration, nothing is published |

## Consequences

- There is no round-the-clock event processing: while the VM is off, the manager does not receive events or raise
  alerts. Project materials must not claim that detections run 24/7.
- The server becomes a regular event source and a host for Docker services rather than a manager host. The earlier
  concern about running an agent on the same machine as the manager no longer applies.
- Wazuh rule testing (`wazuh-logtest`) runs on the manager in the VM, and results are committed to `tests/wazuh/`.
- The agents on the server and on lab VMs need the Wazuh VM to be running. The VM's Tailscale device key must have
  key expiry disabled.
- The architecture does not affect the repository content: Sigma rules, native Wazuh rules, samples and CI do not
  depend on where the manager runs. The manager can be moved to the server later without changing any rule.

## Observations

- Events generated on the server while the VM was off reach the manager after the VM is powered on and keep their
  original timestamps (verified manually on a short outage).
- Agents on lab VMs in the VMware network connect to the manager and deliver events.
- Agent memory usage on the server: 54.8 MB at idle, 55.7 MB peak. The idle server with the agent, auditd, fail2ban,
  Tailscale and Docker without containers: used 613 MiB, available 6.4 GiB of 7.0 GiB (details in `docs/capacity.md`).

## Not verified

- The agent buffer limit while the manager is unreachable (the `client_buffer` setting in the agent configuration;
  check the default against the Wazuh documentation). A long outage may lose part of the events.
- Behavior during long VM downtime (hours, days) and the volume of events accumulated in that time.
- Behavior when the agent or the server restarts while the VM is off (an in-memory buffer may not survive).
- `alerts.json` rotation and its effect on indexing after a long outage.

## When to revisit

- If the project needs to demonstrate round-the-clock detection, move the manager to the server and keep the indexer
  and dashboard in the VM.
- If a buffer test shows event loss during realistic VM downtime.
- If the VM's 6 GB stops being enough for the detection set and telemetry volume.
