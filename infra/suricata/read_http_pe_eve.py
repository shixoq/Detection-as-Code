#!/usr/bin/env python3
"""Summarize tagged HTTP PE lab transactions and their file/alert metadata.

Run on GW after the capture. Reduced JSON output omits endpoints and flow IDs.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

CASES = ("dev1.exe", "dev2.dat", "dev3", "neg1.exe", "neg2.bin",
         "neg3.bin", "neg4.bin", "neg5-upload")


def events(path: Path):
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            yield event


def summarize(path: Path, tag: str) -> list[dict]:
    prefix = f"/dac-pe/{tag}/"
    transactions = {}
    counts = Counter()
    rows = []
    for event in events(path):
        if event.get("event_type") != "http":
            continue
        http = event.get("http") or {}
        url = http.get("url", "")
        if not url.startswith(prefix) or url[len(prefix):] not in CASES:
            continue
        case = url[len(prefix):]
        if "flow_id" not in event or "tx_id" not in event:
            raise ValueError("tagged HTTP record lacks flow_id or tx_id; keep it locally for inspection")
        transactions[event["flow_id"], event["tx_id"]] = case
        counts[case] += 1
        rows.append({"case": case, "type": "http", "time": event.get("timestamp"),
                     "interface": event.get("in_iface"),
                     **{key: http.get(key) for key in ("http_method", "status", "length",
                                                     "http_content_type")}})
    # File/alert records can precede the HTTP log, so correlate in a second pass.
    for event in events(path):
        kind = event.get("event_type")
        if kind not in ("fileinfo", "alert"):
            continue
        tx_id = event.get("tx_id", (event.get("fileinfo") or {}).get("tx_id"))
        case = transactions.get((event.get("flow_id"), tx_id))
        if case is None:
            continue
        row = {"case": case, "type": kind, "time": event.get("timestamp"),
               "interface": event.get("in_iface"), "direction": event.get("direction")}
        if kind == "fileinfo":
            info = event.get("fileinfo") or {}
            row.update({key: info.get(key) for key in ("state", "gaps", "size", "magic", "sha256")})
        else:
            info = event.get("alert") or {}
            row.update({key: info.get(key) for key in ("signature_id", "rev", "signature")})
        rows.append(row)
    rows.append({"type": "summary", "run_tag": tag,
                 "http_records": {case: counts[case] for case in CASES},
                 "project_alerts": {case: sum(row.get("type") == "alert"
                                              and row.get("case") == case
                                              and row.get("signature_id") == 9001002
                                              for row in rows) for case in CASES}})
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True)
    parser.add_argument("--eve", type=Path, default=Path("/var/log/suricata/eve.json"))
    args = parser.parse_args()
    if re.fullmatch(r"h[0-9]{14}", args.tag) is None:
        parser.error("--tag must be h followed by 14 digits")
    for row in summarize(args.eve, args.tag):
        print(json.dumps(row))


if __name__ == "__main__":
    main()
