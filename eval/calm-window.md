# Calm window for stage 6

Rules under evaluation: commit `9eb4925` (tag `v0.6-tests`). They are not changed during the window.

- Collected: 2026-12-28, three sessions, 2.93 hours in total (times are the manager clock, UTC).
- Planned length: at least 1 hour of ordinary activity, in one or more sessions. The first plan of 3 days was
  dropped for lack of time to keep the VMs running. Only events inside the sessions below are counted.
- Limitation: with no alerts in T hours, the 95% upper bound is about 3/T alerts per hour (assuming a constant
  random rate): up to 3 per hour for T = 1. Daily and weekly activity is not represented.
- Hosts: WS-01, server-linux-1, GW and DC-01 (DC-01 was planned to stay off but was running). WS-02 and Kali off.
- Data: `logall_json` archives and alerts on the manager.

Checked before the start: the native Wazuh rule files on the manager match the repository line by line
(whitespace differs), and a manual LSASS handle request on WS-01 (before the start) reached the manager
as Sysmon event 10.

## Sessions

| Start (UTC) | End (UTC) | Hosts |
|---|---|---|
| 09:08 | 09:50 | all four |
| 10:21 | 11:13 | all four |
| 11:32 | 12:54 | all four |

## What was done in the window

No attack scenarios or rule tests. Record ordinary activity here, one line per session.

| Date (UTC) | Host | Activity |
|---|---|---|

## Gaps

Agent disconnects and powered-off periods.

| From | To | Host | Reason |
|---|---|---|---|
| 09:50 | 10:21 | all, including the manager | Power cut |
| 11:13 | 11:32 | all, including the manager | Power cut |

After the power cuts the manager needed a manual file system check, and an added disk had to be reattached.
The extract made afterwards has events up to 13:10, past the last session. Events still in flight at the
moment of a cut may be lost. Archive time is the time the manager received an event, not the time on the host.

Changes to the lab before the window: the WS-01 Sysmon configuration was changed to log connections to port 445.
Sysmon event 10 was missing from about 2026-12-25 07:02 until it was restored on 2026-12-27.
