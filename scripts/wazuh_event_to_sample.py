#!/usr/bin/env python3
"""Turn captured Wazuh archive events (Sysmon Event ID 1) into test inputs.

Two outputs are supported:

1. A flat sample for the Sigma tests (Sysmon field names such as Image and CommandLine):
     python scripts/wazuh_event_to_sample.py events.jsonl --list
     python scripts/wazuh_event_to_sample.py events.jsonl --pick 3 --out tests/samples/<id>/positive/name.json

2. Anonymized input lines for wazuh-logtest, one event per line (the original agent event, field "full_log"):
     python scripts/wazuh_event_to_sample.py events.jsonl --picks 3,6,10 --logtest-out tests/wazuh/name.jsonl

events.jsonl holds one archives.json line per event, extracted on the manager.
Flat samples keep only the fields listed in FIELDS. For logtest input, process and logon GUIDs are replaced with
placeholders that stay consistent inside one event; the Sysmon provider GUID is a public constant and is kept.
"""
from __future__ import annotations

import argparse
import json
import re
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

SYSMON_PROVIDER_GUID = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
GUID_RE = re.compile(r"\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}")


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


def anonymize_full_log(full_log: str) -> str:
    """Replace GUIDs with stable placeholders; the result is still the same single-line JSON."""
    mapping: dict[str, str] = {}

    def replace(match: re.Match) -> str:
        guid = match.group(0)
        if guid.lower() == SYSMON_PROVIDER_GUID:
            return guid
        if guid not in mapping:
            mapping[guid] = "{00000000-0000-4000-8000-%012d}" % (len(mapping) + 1)
        return mapping[guid]

    return GUID_RE.sub(replace, full_log)


def describe(events: list[dict]) -> None:
    for index, event in enumerate(events, 1):
        win = event["data"]["win"]
        data = win["eventdata"]
        print(f"{index:3} eid={win['system'].get('eventID'):>4} "
              f"parent={unescape(data.get('parentImage') or data.get('parentProcessName') or '-')[-40:]:40} "
              f"cmd={unescape(data.get('commandLine') or '-')[:90]}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("events", type=Path, help="JSON Lines file with archive events")
    parser.add_argument("--list", action="store_true", help="list events and exit")
    parser.add_argument("--pick", type=int, help="1-based index of the event for a flat sample")
    parser.add_argument("--out", type=Path, help="output sample file for --pick")
    parser.add_argument("--note", default="Captured on a lab VM and reduced to the fields used by the rule tests",
                        help="text for the _note field")
    parser.add_argument("--picks", help="comma-separated 1-based indexes for --logtest-out")
    parser.add_argument("--logtest-out", type=Path, help="output file with one anonymized event per line")
    args = parser.parse_args(argv)

    events = load_events(args.events)

    if args.logtest_out:
        if not args.picks:
            parser.error("--picks is required with --logtest-out")
        indexes = [int(part) for part in args.picks.split(",")]
        lines = [anonymize_full_log(events[i - 1]["full_log"]) for i in indexes]
        args.logtest_out.parent.mkdir(parents=True, exist_ok=True)
        args.logtest_out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {len(lines)} line(s) to {args.logtest_out}")
        return 0

    if args.list or args.pick is None:
        describe(events)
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
