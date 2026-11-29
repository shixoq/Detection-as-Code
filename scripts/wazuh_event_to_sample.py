#!/usr/bin/env python3
"""Turn a captured Wazuh archive event (Sysmon Event ID 1) into a flat sample file.

The samples used by the Sigma tests are flat JSON objects with Sysmon field names
(Image, CommandLine, ParentImage, ...). This script avoids copying events by hand.

Usage:
  python scripts/wazuh_event_to_sample.py events.jsonl --list
  python scripts/wazuh_event_to_sample.py events.jsonl --pick 3 --out tests/samples/<id>/positive/name.json

events.jsonl holds one archives.json line per event (for example extracted on the manager).
Only the fields listed in FIELDS are kept. GUIDs, hashes, process and logon identifiers
and the agent address are dropped.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Wazuh eventdata key -> Sysmon/Sigma field name
FIELDS = {
    "utcTime": "UtcTime",
    "image": "Image",
    "originalFileName": "OriginalFileName",
    "commandLine": "CommandLine",
    "currentDirectory": "CurrentDirectory",
    "user": "User",
    "integrityLevel": "IntegrityLevel",
    "parentImage": "ParentImage",
    "parentCommandLine": "ParentCommandLine",
}


def unescape(value: str) -> str:
    """Wazuh stores eventdata strings with JSON escapes inside the JSON value; undo one level."""
    try:
        return json.loads('"' + value + '"')
    except ValueError:
        return value


def load_events(path: Path) -> list[dict]:
    events = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                events.append(json.loads(line))
    return events


def to_sample(event: dict, note: str) -> dict:
    win = event["data"]["win"]
    system, data = win["system"], win["eventdata"]
    if system.get("eventID") != "1" or "Sysmon" not in system.get("channel", ""):
        raise ValueError("only Sysmon Event ID 1 is supported")
    sample = {"_note": note, "EventID": 1, "Channel": system["channel"]}
    for source_key, field in FIELDS.items():
        if source_key in data:
            sample[field] = unescape(data[source_key])
    return sample


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("events", type=Path, help="JSON Lines file with archive events")
    parser.add_argument("--list", action="store_true", help="list events and exit")
    parser.add_argument("--pick", type=int, help="1-based index of the event to convert")
    parser.add_argument("--out", type=Path, help="output sample file")
    parser.add_argument("--note", default="Captured on a lab VM and reduced to the fields used by the rule tests",
                        help="text for the _note field")
    args = parser.parse_args(argv)

    events = load_events(args.events)
    if args.list or args.pick is None:
        for index, event in enumerate(events, 1):
            win = event["data"]["win"]
            data = win["eventdata"]
            print(f"{index:3} eid={win['system'].get('eventID'):>4} "
                  f"parent={unescape(data.get('parentImage') or data.get('parentProcessName') or '-')[-40:]:40} "
                  f"cmd={unescape(data.get('commandLine') or '-')[:90]}")
        return 0

    if args.out is None:
        parser.error("--out is required with --pick")
    sample = to_sample(events[args.pick - 1], args.note)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(sample, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
