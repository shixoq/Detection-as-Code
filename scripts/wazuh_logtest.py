#!/usr/bin/env python3
"""Run event lines through the Wazuh logtest API and print which rule fires.

Run it on the Wazuh manager (the API listens on localhost:55000).

  python3 wazuh_logtest.py events.txt
  python3 wazuh_logtest.py events.txt --print-requests

The events file holds one original event per line. It can contain JSON lines or raw syslog/audit lines, for example
files in tests/wazuh/.
The script asks for the API user name and password and does not store them.
--print-requests prints one ready request body per line instead of calling the API, so the bodies can be pasted
into the dashboard API console (PUT /logtest) when no API credentials are at hand.

The default log format is syslog. Windows event channel events cannot be tested this way: logtest decodes them as plain
JSON (also through the API with log_format eventchannel), so the Windows rules never see them. Use the script for
rules on syslog-style, JSON and audit logs.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

API = "https://localhost:55000"


def call(method: str, path: str, *, bearer: str | None = None, basic: str | None = None, body: dict | None = None) -> str:
    context = ssl.create_default_context()
    context.check_hostname = False  # the manager API uses a self-signed certificate on localhost
    context.verify_mode = ssl.CERT_NONE
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, context=context, timeout=120) as response:
        return response.read().decode()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("events", type=Path, help="file with one event per line")
    parser.add_argument("--format", default="syslog", help="logtest log_format (default: syslog)")
    parser.add_argument("--location", default="syslog", help="logtest location (default: syslog)")
    parser.add_argument("--print-requests", action="store_true", help="print request bodies and exit")
    args = parser.parse_args(argv)

    # Split on newlines only: enriched auditd events contain the 0x1D character, which splitlines() treats as a break.
    lines = [line for line in args.events.read_text(encoding="utf-8").split("\n") if line.strip()]

    if args.print_requests:
        for line in lines:
            print(json.dumps({"event": line, "log_format": args.format, "location": args.location}))
        return 0

    user = input("API user: ")
    password = getpass.getpass("API password: ")
    token = call("POST", "/security/user/authenticate?raw=true", basic=f"{user}:{password}").strip()

    session = None
    for number, line in enumerate(lines, 1):
        body = {"event": line, "log_format": args.format, "location": args.location}
        if session:
            body["token"] = session
        try:
            reply = json.loads(call("PUT", "/logtest", bearer=token, body=body))
        except urllib.error.HTTPError as error:
            print(f"{number}: HTTP {error.code}: {error.read().decode()[:300]}")
            return 1
        data = reply.get("data", {})
        session = data.get("token", session)
        output = data.get("output", {})
        rule = output.get("rule", {})
        decoder = output.get("decoder", {}).get("name")
        if rule:
            print(f"{number}: decoder={decoder} alert={data.get('alert')} rule={rule.get('id')} "
                  f"level={rule.get('level')} | {rule.get('description')}")
        else:
            print(f"{number}: decoder={decoder} no rule matched; reply: {json.dumps(reply)[:300]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
