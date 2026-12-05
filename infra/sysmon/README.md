# Sysmon configuration for the lab

The lab Windows VM uses the SwiftOnSecurity configuration (Creative Commons Attribution 4.0,
https://github.com/SwiftOnSecurity/sysmon-config). The configuration itself is not stored here. This folder keeps only
the changes made on top of it.

## Why a change is needed

The upstream configuration has an empty `ProcessAccess` block with `onmatch="include"`. Sysmon then never writes event
10 (process access), and detections of credential access to LSASS get no data.

## Files

- `processaccess-lsass.xml`: the block that logs every access to `lsass.exe`. It is meant as a baseline: excludes for
  legitimate sources are added after the events of the lab have been collected and reviewed.
- `enable-lsass-processaccess.ps1`: writes a copy of a configuration file with that block in place of the empty one.
  It does not touch the source file or the running Sysmon, and it stops if the file does not contain exactly one
  `ProcessAccess` include block.

## Use

1. Make a snapshot of the VM and keep a copy of the configuration that is in use.
2. Create the new file:
   `powershell -NoProfile -ExecutionPolicy Bypass -File enable-lsass-processaccess.ps1 -Source <current.xml> -Output <new.xml>`
3. Apply it: `Sysmon64.exe -c <new.xml>`. Sysmon validates the file and keeps the old configuration if it is invalid.
4. Check that event 10 appears: `Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-Sysmon/Operational"; Id=10}`.

## Roll back

Apply the saved copy of the previous configuration: `Sysmon64.exe -c <current.xml>`.

## Volume

Event 10 for LSASS can be frequent, because system components read the process all the time. Check the size of the
Sysmon log and the number of events per hour after the change, and add excludes (or raise the log size) if needed.
