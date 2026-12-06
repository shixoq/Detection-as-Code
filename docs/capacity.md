# Resource usage

A living document: after each new service on the server, add a row to the measurement log.
Add the next service only if there is enough headroom.

## Resources

| Node | RAM | Swap | Notes |
|---|---|---|---|
| Server (Ubuntu Server) | 8 GB, cannot be upgraded | `/swap.img` 4 GB, `vm.swappiness=10` | Docker, Wazuh agent, more services later |
| Wazuh VM (VMware, NAT) | 6 GB | see the VM | Manager, indexer and dashboard (all-in-one), reachable over Tailscale |

The decision to run the manager in the VM instead of on the server is recorded in
`docs/adr/0001-wazuh-allinone-in-vm.md`.

## Measurement log (server)

| Date | Step | What was measured | Value | RAM used / available, swap |
|---|---|---|---|---|
| 2026-11-27 | `wazuh-agent` connected | sum of agent processes (systemd data) | 54.8 MB now, 55.7 MB peak | `free -h` not captured |
| | clean system (before Docker) | `free -h` | not captured | not captured |
| | after Docker | `free -h` | not captured | not captured |
| 2026-11-27 | idle: Wazuh agent, auditd, fail2ban, Tailscale, Docker without containers | `free -h` | used 613 MiB, buff/cache 717 MiB, free 5.9 GiB | available 6.4 GiB of 7.0 GiB, swap 0 of 4.0 GiB |
| 2026-12-05 | idle: same services, longer uptime, no application containers | `free -h` | used 699 MiB, buff/cache 1.7 GiB, free 4.9 GiB | available 6.3 GiB of 7.0 GiB, swap not captured |

Empty cells mean the measurement was not taken, not that the value is zero.

### Top processes by RSS, 2026-11-27 (idle system, Docker without containers)

| Process | RSS, MB |
|---|---|
| dockerd | 93.5 |
| containerd | 44.8 |
| tailscaled | 43.4 |
| snapd | 43.0 |
| unattended-upgr | 32.1 |
| fail2ban-server | 30.5 |
| networkd-dispatcher | 29.6 |
| systemd-journald | 24.8 |
| wazuh-modules (part of the agent) | 23.2 |

The nine heaviest processes add up to roughly 365 MB. RSS counts shared memory more than once, so this sum is an
upper estimate. Actual usage is read from `used` and `available` in `free -h`.
`docker stats` prints only the header when no containers are running.

## How to measure

On the server, under the same conditions (idle system, 5 minutes after a service starts):

```bash
free -h
ps -eo rss,comm --sort=-rss | head -n 10
docker stats --no-stream
systemctl status wazuh-agent --no-pager | grep -i memory
```

Record what is running, `used` and `available` from `free -h`, swap usage and the heaviest processes.
`available` matters more than `free`: Linux uses free memory for the page cache.

## Thresholds

The rule for deciding whether to add the next service (to be refined as measurements accumulate):

- idle `available` memory should stay at or above 3 GB after a service is added;
- sustained swap usage above 1 GB is a signal not to add more services.

## Notes

- The Wazuh indexer is not moved to the server.
- Measurements for the Wazuh VM are kept separately: `free -h` inside the VM and the RAM allocated in VMware.
