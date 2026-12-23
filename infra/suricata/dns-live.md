# Deploy and verify the DNS rule on GW

On 2026-12-12, the preflight showed only `suricata.rules` under `/var/lib/suricata/rules`, no active
includes and no matches for SID 9001001 in the inspected rule trees. The isolated configuration
and all three anonymized pcap replays passed on Suricata 8.0.8.

On 2026-12-14, the full configuration test passed. The [live run](../../tests/suricata/dns-long-hex-label/live-summary.json)
`l20261214130622` matched the predictions in step 5 for all seven cases. The supplied EVE summary
records three alerts from the running sensor. It contains no service reload messages.

On 2026-12-14 GW had no Wazuh agent. Since 2026-12-21 it runs one that ships the sensor's local EVE to the
manager (see [Wazuh delivery](#wazuh-delivery-is-a-separate-step)); its purpose is independent of whether
the sensor itself is compromised.

## Read the current sensor configuration first

On GW, in Bash:

```bash
sudo grep -nF -B 2 -A 12 'rule-files:' /etc/suricata/suricata.yaml
sudo grep -nF -e 'default-rule-path:' -e 'include:' -e '!include' /etc/suricata/suricata.yaml
sudo grep -RnF --include='*.rules' '9001001' /var/lib/suricata/rules /etc/suricata
```

The first two searches show the rule list, path, and any configuration includes; comments may be
included and must be distinguished from active settings. The last search finds the candidate ID
in the conventional rule/config directories, including copies not necessarily loaded. Inspect a
match's actual SID rather than assuming every numeric substring is a collision. No matches is a
normal search result. Preserve errors for missing or unreadable paths.

If the configured list/include paths point elsewhere, inspect those paths too before declaring the
SID free. An exclusive `-S` replay establishes matching, not absence of collisions in the live set.

Check whether GW's Wazuh agent currently collects Suricata EVE:

```bash
systemctl is-active wazuh-agent
sudo grep -nF -B 3 -A 3 'eve.json' /var/ossec/etc/ossec.conf /var/ossec/etc/shared/agent.conf
```

If an agent or shared configuration file is absent, record that result; do not install or edit it
based only on this search. Collection requires a JSON localfile entry for the actual live EVE path.
Agent activity alone does not establish that a particular alert reaches the Wazuh manager.

## 1. Save the config and install the project file

Copy the current repository file `rules/suricata/dac_dns.rules` to `/tmp/dac_dns.rules` on GW.
Then, in Bash:

```bash
dac_backup_dir=$(mktemp -d "$HOME/dac-suricata-before.XXXXXX")
sudo cp -pL /etc/suricata/suricata.yaml "$dac_backup_dir/suricata.yaml"
printf 'Config backup: %s/suricata.yaml\n' "$dac_backup_dir"
```

Keep the printed backup path. The copy retains the current file's ownership, mode, and timestamps.
The small installer below creates the project file exclusively and fails if it already exists.
It does not overwrite an existing project file or the generated ET `suricata.rules`.

```bash
sudo python3 - <<'PY'
import grp
import os
from pathlib import Path

source = Path('/tmp/dac_dns.rules').read_bytes()
if b'sid:9001001;' not in source:
    raise SystemExit('Expected project SID 9001001 in /tmp/dac_dns.rules')
group_id = grp.getgrnam('suricata').gr_gid
target = Path('/etc/suricata/rules/dac_dns.rules')
target.parent.mkdir(parents=True, exist_ok=True)
with target.open('xb') as handle:
    handle.write(source)
os.chown(target, 0, group_id)
os.chmod(target, 0o640)
print('Created', target)
PY
```

If backup or installation fails, stop and inspect the error. An existing destination needs review;
do not remove it merely to make the installer succeed.

## 2. Include that file and validate the complete config

Open the config on GW:

```bash
sudo nano /etc/suricata/suricata.yaml
```

Change the confirmed active list to exactly:

```yaml
rule-files:
  - suricata.rules
  - /etc/suricata/rules/dac_dns.rules
```

Keep the existing `suricata.rules` entry and other configuration. The absolute project path keeps
it outside the generated vendor-rule directory. In nano, save with Ctrl+O, Enter, then Ctrl+X.

Run a full configuration test with the same user/group as the live service, including existing rules:

```bash
dac_fullcheck_dir=$(sudo mktemp -d /var/tmp/dac-suricata-check.XXXXXX)
sudo chown suricata:suricata "$dac_fullcheck_dir"
printf 'Validation output: %s\n' "$dac_fullcheck_dir"
sudo suricata -T -c /etc/suricata/suricata.yaml --init-errors-fatal --set unix-command.enabled=no --user suricata --group suricata -l "$dac_fullcheck_dir"
```

There is deliberately no `-S` here: this test loads the complete configured rule set.
Stop if it fails; do not reload the running sensor. Save the errors and compare them with the prior
working configuration. Additional logs from the test can be read with `sudo` in the printed directory.

The full test on GW reported the following on 2026-12-14.

```text
i: suricata: configuration provided was successfully loaded. Exiting.
```

`-T` exits after validation. The running sensor applies the updated rules in the next step.

## 3. Reload only after the test succeeds

In the first GW terminal, follow only new engine messages. Leave this running during the reload.

```bash
sudo tail -n 0 -F /var/log/suricata/suricata.log
```

In a second GW terminal, send one reload signal to the main service process.

```bash
sudo systemctl kill --signal=USR2 --kill-whom=main suricata.service
systemctl is-active suricata.service
```

If `systemctl` rejects `--kill-whom` as an unknown option, use the older spelling `--kill-who=main`
in its place. Send the signal only once if the command succeeds. Suricata 8.0.8 reloads rule-related
configuration, including `rule-files`, on USR2. The live process was started without `-S`.

Look for a fresh `rule reload starting` followed by `rule reload complete` without load errors.
The reload is asynchronous. `active` tells you the service is running while it processes the signal.
If the log shows errors or completion is missing, save the new log lines and check
`sudo journalctl -u suricata.service --since '5 minutes ago' --no-pager` before continuing.
After completion, press Ctrl+C in the first terminal to stop `tail`.

Reference: [Suricata 8.0.8 rule reloads](https://docs.suricata.io/en/suricata-8.0.8/rule-management/rule-reload.html).

## 4. Repeat the seven DNS scenarios

On Kali, start the [temporary responder](lab_dns_responder.py) again. Enter the current Kali lab
IPv4 address and keep the responder running for the seven lookups.

```bash
read -r -p 'Kali lab IPv4 address: ' dac_dns_ip
sudo python3 -u /tmp/lab_dns_responder.py --bind "$dac_dns_ip"
```

On WS-01, run the [PowerShell query block in step 3 of dns-dev.md](dns-dev.md#3-send-development-queries-from-ws-01).
Enter Kali's current lab IPv4 address and choose `l` (lowercase L) for a live run. Copy the new tag
printed by PowerShell. Expect the test A address for all seven queries and one project alert each for
`dev1`, `dev2`, and `dev3`. Stop the temporary responder with Ctrl+C after the lookups finish.

## 5. Check live EVE on GW

Run the entire Bash block below and enter the new tag when prompted. The reader uses the live
`/var/log/suricata/eve.json` and only prints the tagged lab cases. It requires no replay directory.

```bash
read -r -p 'Live run tag from WS-01: ' dac_live_tag
sudo python3 - "$dac_live_tag" <<'PY'
import json
import re
import sys
from collections import Counter

tag = sys.argv[1]
if not re.fullmatch(r'l[0-9]{14}', tag):
    raise SystemExit('Expected the complete live tag, for example l20261212120000')
cases = ('neg1', 'neg2', 'neg3', 'neg4', 'dev1', 'dev2', 'dev3')
suffix = '.' + tag + '.dac.test'
counts = {'request': Counter(), 'response': Counter(), 'alert': Counter()}
alerts = []
with open('/var/log/suricata/eve.json', encoding='utf-8') as handle:
    for line in handle:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        dns = event.get('dns') or {}
        names = [item.get('rrname', '') for item in dns.get('queries', [])]
        if not names and dns.get('rrname'):
            names = [dns['rrname']]
        names = [name.lower().rstrip('.') for name in names if name.lower().rstrip('.').endswith(suffix)]
        if not names:
            continue
        if event.get('event_type') == 'dns':
            kind = dns.get('type')
            if kind in ('query', 'request'):
                counts['request'].update(names)
            elif kind in ('answer', 'response'):
                counts['response'].update(names)
        elif event.get('event_type') == 'alert' and event.get('alert', {}).get('signature_id') == 9001001:
            counts['alert'].update(names)
            alerts.append({
                'time': event.get('timestamp'), 'interface': event.get('in_iface'),
                'sid': event['alert']['signature_id'], 'revision': event['alert'].get('rev'),
                'direction': event.get('direction'), 'names': names,
            })
print('Live run:', tag)
print('Case  Requests  Responses  Alerts')
for case in cases:
    ending = '.' + case + suffix
    totals = [sum(n for name, n in values.items() if name.endswith(ending)) for values in counts.values()]
    print(f'{case:5} {totals[0]:8} {totals[1]:10} {totals[2]:7}')
print('Project alerts:', len(alerts))
for alert in alerts:
    print(json.dumps(alert))
PY
```

Expect one request and one response per case, zero project alerts for `neg1` through `neg4`, and
one for each `dev` case. Check that all three alert records show revision 1, `ens33`, and `to_server`.
Missing DNS rows require checking capture and logging, including possible EVE rotation. The reader
only counts alerts carrying DNS metadata for this run. It ignores unrelated ET signatures.

## Rollback for this initial deployment

Use the saved backup path from step 1. While it remains in the original terminal variable:

```bash
sudo cp -p "$dac_backup_dir/suricata.yaml" /etc/suricata/suricata.yaml
```

Restore only the saved known config from this deployment. If other config edits occurred later,
review a diff instead of overwriting them. Validate the restored complete config as in step 2,
then send USR2 as in step 3 and confirm reload completion.
The separate project file can remain on disk unreferenced; deletion is not needed for rollback.

## Wazuh delivery is a separate step

A local EVE alert is not a Wazuh alert until the manager shows it. The path is Suricata → EVE JSON →
Wazuh agent on GW → manager. Since 2026-12-21 GW runs Wazuh agent 4.14.7 (name `GW`, held with
`apt-mark hold`) with this entry appended to `/var/ossec/etc/ossec.conf`:

```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
</ossec_config>
```

The alerts arrive as native rule 153001; see the [write-up](../../docs/detections/dns-long-hex-label.md#wazuh-delivery).

Reference: [Wazuh Suricata integration](https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html).
