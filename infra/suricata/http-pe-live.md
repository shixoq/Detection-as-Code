# Deploy and verify the HTTP PE rule on GW

Status: isolated `-T` and all three HTTP fixture replays passed on Suricata 8.0.8. The
[reviewed report](../../tests/suricata/http-pe-download/fixture-report.json) records 3/3/0 alerts.
The supplied live preflight shows `suricata.rules` and `/etc/suricata/rules/dac_dns.rules` in the
active rule list, with no active includes visible and no reported SID 9001002 matches in the
inspected rule trees. The user subsequently reported that the full configuration test after
adding the HTTP rule succeeded. The fresh [live run](../../tests/suricata/http-pe-download/live-summary.jsonl)
`h20261216141608` on 2026-12-16 matched all eight predictions: three response alerts and none on
the five controls. The supplied output contains no service reload messages. The procedure below
documents the deployment and allows it to be repeated. Keep the offline documentation-subnet
configuration out of the live service.

## 1. Inspect the current rule set

On GW, in Bash:

```bash
suricata -V
systemctl is-active suricata.service
sudo grep -nF -B 2 -A 15 'rule-files:' /etc/suricata/suricata.yaml
sudo grep -nF -e 'default-rule-path:' -e 'include:' -e '!include' /etc/suricata/suricata.yaml
sudo grep -RnF --include='*.rules' '9001002' /var/lib/suricata/rules /etc/suricata
```

No matches from the last command is normal before deployment. Review actual SID fields in any
matches and any unreadable paths. Inspect additional active include/rule directories if configured.
An isolated `-S` replay cannot prove a SID is free in the live rule set.

## 2. Back up and install the separate project file

Transfer [dac_http.rules](../../rules/suricata/dac_http.rules) to `/tmp/dac_http.rules` on GW.
If the SID is free, save the configuration and keep the printed backup path:

```bash
dac_http_backup=$(mktemp -d "$HOME/dac-before-http-pe.XXXXXX")
sudo cp -pL /etc/suricata/suricata.yaml "$dac_http_backup/suricata.yaml"
printf 'Config backup: %s/suricata.yaml\n' "$dac_http_backup"
```

Continue only if the backup succeeded. The installer creates a new file without overwriting any
existing destination:

```bash
sudo python3 - <<'PY'
import grp
import os
from pathlib import Path

source = Path('/tmp/dac_http.rules').read_bytes()
if b'sid:9001002;' not in source:
    raise SystemExit('Expected project SID 9001002 in /tmp/dac_http.rules')
target = Path('/etc/suricata/rules/dac_http.rules')
target.parent.mkdir(parents=True, exist_ok=True)
with target.open('xb') as handle:
    handle.write(source)
os.chown(target, 0, grp.getgrnam('suricata').gr_gid)
os.chmod(target, 0o640)
print('Created', target)
PY
```

If installation fails or the file already exists, inspect it before proceeding. Leave vendor rules
and the DNS rule unchanged.

## 3. Add the include and validate the full configuration

```bash
sudo nano /etc/suricata/suricata.yaml
```

Add one entry to the active `rule-files` list:

```yaml
  - /etc/suricata/rules/dac_http.rules
```

Preserve every existing entry, including `suricata.rules` and `dac_dns.rules`. Do not create a
second `rule-files` section. Save and run the full test without `-S`:

```bash
dac_http_check=$(sudo mktemp -d /var/tmp/dac-suricata-http-check.XXXXXX)
sudo chown suricata:suricata "$dac_http_check"
printf 'Validation output: %s\n' "$dac_http_check"
sudo suricata -T -c /etc/suricata/suricata.yaml --init-errors-fatal --set unix-command.enabled=no --user suricata --group suricata -l "$dac_http_check"
```

Stop if the full test fails. Save the errors; do not reload a configuration that did not validate.

## 4. Reload after validation succeeds

In the first GW terminal:

```bash
sudo tail -n 0 -F /var/log/suricata/suricata.log
```

In a second GW terminal:

```bash
sudo systemctl kill --signal=USR2 --kill-whom=main suricata.service
systemctl is-active suricata.service
```

If `systemctl` rejects `--kill-whom`, use `--kill-who=main`. A successful signal is sent only once.
Wait for fresh reload-start and reload-complete messages without loading errors. The service's
`active` status alone is not confirmation of reload completion. Stop `tail` with Ctrl+C afterward.

## 5. Repeat all eight scenarios with a new tag

Restart the temporary Kali server from [step 1 of the capture procedure](http-pe-dev.md#1-start-the-endpoint-on-kali).
Run the full [WS-01 PowerShell block](http-pe-dev.md#3-send-the-eight-cases-from-ws-01) again. It
generates a fresh `h` tag. Preserve that tag and client/server output. No new pcap is required for
this initial live check; read the live EVE file after the requests finish.

Transfer the latest [read_http_pe_eve.py](read_http_pe_eve.py) to `/tmp/read_http_pe_eve.py` on GW.
This version includes project-alert counts in its summary. In Bash:

```bash
read -r -p 'New run tag from WS-01: ' dac_http_live_tag
sudo python3 /tmp/read_http_pe_eve.py --tag "$dac_http_live_tag"
```

Predictions for the fresh live run:

| Cases | HTTP records | Status | SID 9001002 alerts |
|---|---:|---:|---:|
| dev1.exe, dev2.dat, dev3 | 1 per case | 200 | 1 per case |
| neg1.exe, neg2.bin, neg3.bin, neg4.bin, neg5-upload | 1 per case | 200 | 0 |

Require all three project alerts to have revision 1, direction `to_client` and interface `ens33`.
The summary counts SID 9001002 only; unrelated ET alerts are printed separately. Check metadata
in the individual records as well as counts. Missing HTTP rows require checking logging, file
rotation and capture visibility; an unobserved control is not a passing negative case.

Stop the Kali endpoint with Ctrl+C after all requests finish. Return the client/server output,
full-config test result, reload messages, and the tagged EVE summary. This verifies local Suricata
behavior; delivery to Wazuh needs its own confirmation.

## Rollback

Using the saved backup path in the original terminal:

```bash
sudo cp -p "$dac_http_backup/suricata.yaml" /etc/suricata/suricata.yaml
```

Restore only this known deployment backup. If other configuration changes have occurred since,
review a diff first. Validate the restored configuration as in step 3, then reload and confirm
completion as in step 4. The unreferenced project rule file can remain on disk.
