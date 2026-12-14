# Verify visibility between two lab VMs

Status: observed on 2026-12-12, based on the EVE records supplied by the user.

## Recorded result

Suricata observed the WS-01-to-Kali probe on `ens33` at `2026-12-12T11:11:29.592936+0000`.
GW was neither the source nor the destination. Addresses below use documentation placeholders.

| Field | Observed value |
|---|---|
| Sensor engine | Suricata 8.0.8, AF_PACKET |
| Source | WS-01, `192.0.2.10` |
| Destination | Kali, `192.0.2.20`, TCP port 8008 |
| EVE event | `http`, `pkt_src: wire/pcap`, `in_iface: ens33` |
| Request | `GET /dac-visibility-ws-01`, User-Agent `dac-visibility/1.0` |
| Response | HTTP 200, length 18 |
| Existing rule | SID 2034635, revision 4, `ET INFO Python BaseHTTP ServerBanner` |
| Existing alert | `allowed`, severity 3, response direction |
| File event | Closed response file, size 18, no gaps |

This confirms passive inspection of this specific exchange between two other VMs. The ET alert is
about the server banner; it is not a project signature or an alert about the probe User-Agent.
The supplied records do not establish capture of every subnet flow or DNS visibility for this path.

The alert's `flow.start` was `2025-12-12T11:11:29.591691+0000`, while its event timestamp was in 2026.
The source of this discrepancy is unknown. Check clocks on the lab VMs before recording the next
capture, and do not infer a year-long flow from this supplied record.

## Procedure for repeating the check

Purpose: check whether Suricata on GW observes an HTTP exchange between WS-01 and Kali, where GW
is neither endpoint. The user recalls monitoring their shared subnet with a passive sensor.
The presence of DNS/HTTP events in EVE establishes protocol logging, but does not prove this path.

Use a uniquely marked plaintext HTTP request and look for its protocol event, rather than expecting
an alert. Existing signatures may intentionally exclude traffic between two `HOME_NET` addresses.
This procedure does not install rules, restart Suricata, or change routing or firewall settings.

`192.0.2.20` below is a documentation placeholder: replace it with Kali's current lab IPv4 address.
Use a new marker suffix instead of `01` for repeated runs, changing the reader's markers too.
Record the client, server, timestamp, and observed interface with the result. A successful test
establishes visibility of this particular path; additional protocols and paths need their own checks.

## 1. Kali: start a temporary HTTP endpoint

In Bash, keep this process running until the check is complete:

```bash
python3 -u - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"dac visibility ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

with HTTPServer(("192.0.2.20", 8008), Handler) as server:
    print("Visibility endpoint ready on port 8008; Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
PY
```

The endpoint returns a constant text response without serving files. It binds only to Kali's chosen
lab address. If the port is already occupied or the address is unavailable, report the error instead
of replacing an existing service. Stop this endpoint with Ctrl+C after the check.

## 2. WS-01: send the marked request

In PowerShell on the lab workstation, not on the physical PC:

```powershell
curl.exe --noproxy "*" --http1.1 --connect-timeout 3 --max-time 10 -A "dac-visibility/1.0" "http://192.0.2.20:8008/dac-visibility-ws-01"
```

Expected client response: `dac visibility ok`. Kali should log the GET and its client address.
The direct-IP URL and `--noproxy` avoid DNS and proxy routing during this first check.
An error reaching the endpoint does not establish anything about sensor visibility; resolve endpoint
reachability before interpreting a missing EVE event.

## 3. GW: read the matching EVE HTTP event

Allow a few seconds for transaction logging, then run in Bash:

```bash
sudo python3 - <<'PY'
import json
from collections import deque

markers = {"/dac-visibility-ws-01", "/dac-visibility-gw-01"}
matches = deque(maxlen=10)
with open('/var/log/suricata/eve.json', encoding='utf-8') as handle:
    for line in handle:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        http = event.get('http') or {}
        if event.get('event_type') != 'http' or http.get('url') not in markers:
            continue
        matches.append({
            'time': event.get('timestamp'),
            'interface': event.get('in_iface'),
            'src': event.get('src_ip'),
            'dst': event.get('dest_ip'),
            'port': event.get('dest_port'),
            'url': http.get('url'),
            'user_agent': http.get('http_user_agent'),
            'status': http.get('status'),
        })
for match in matches:
    print(json.dumps(match))
if not matches:
    print('NO MATCHING HTTP EVENTS')
PY
```

The reader scans the current EVE file for only the chosen probe paths and prints the last ten matches.
Check the timestamp, endpoints, port, and marker; a historical match is not a result for a new run.
Adapt the filename if logging rotates during the test or uses a different active output path.

## 4. Conditional control from GW

If WS-01 received the response but its marked EVE record is absent, keep the Kali endpoint running
and send a separate control from GW:

```bash
curl --noproxy '*' --http1.1 --connect-timeout 3 --max-time 10 -A 'dac-visibility/1.0' 'http://192.0.2.20:8008/dac-visibility-gw-01'
```

Repeat the EVE reader. Interpret the result as follows:

| Observation | Interpretation and next step |
|---|---|
| WS probe appears with WS-01 as source and Kali as destination | Suricata sees this exchange between the two other VMs. Continue with controlled DNS traffic and capture. |
| GW probe appears, WS probe does not, and both clients got the response | Logging works for GW's own path. Investigate virtual-switch delivery and capture settings for third-party traffic. |
| Neither probe appears, although the clients got the response | Check capture interface, effective configuration, protocol logging, file rotation, and packet capture before drawing a visibility conclusion. |
| A client cannot get the HTTP response | Establish endpoint reachability first; do not diagnose mirroring from this outcome alone. |

A missing event does not by itself identify the failure. Use a narrowly filtered tcpdump capture
as the next diagnostic if required. One matching HTTP flow does not demonstrate lossless capture of
all subnet traffic or visibility of encrypted application headers.
