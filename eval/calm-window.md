# Calm window for stage 6

Rules under evaluation: commit `9eb4925` (tag `v0.6-tests`). They are not changed during the window.

- Start: 2026-12-26T20:52Z
- Planned length: at least 1 hour of ordinary activity, in one or more sessions. The first plan of 3 days was
  dropped for lack of time to keep the VMs running. Only events inside the sessions below are counted.
- Limitation: with no alerts in T hours, the 95% upper bound is about 3/T alerts per hour (assuming a constant
  random rate): up to 3 per hour for T = 1. Daily and weekly activity is not represented.
- Hosts: WS-01, server-linux-1, GW. WS-02, DC-01 and Kali stay off.
- Data: `logall_json` archives and alerts on the manager.

Checked before the start: the native Wazuh rule files on the manager match the repository line by line
(whitespace differs), and a manual LSASS handle request on WS-01 (before the start) reached the manager
as Sysmon event 10.

## Sessions

| Start (UTC) | End (UTC) | Hosts |
|---|---|---|

## What was done in the window

No attack scenarios or rule tests. Record ordinary activity here, one line per session.

| Date (UTC) | Host | Activity |
|---|---|---|

## Gaps

Agent disconnects and powered-off periods.

| From | To | Host | Reason |
|---|---|---|---|
