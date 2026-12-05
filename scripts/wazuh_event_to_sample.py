#!/usr/bin/env python3
"""Turn captured Wazuh archive events into test inputs.

Supported events: Sysmon Event IDs 1 (process creation) and 10 (process access), and Security Event IDs 4698
(scheduled task created), 4720 (user account created) and 4732 (member added to a local group).

Two outputs are supported:

1. A flat sample for the Sigma tests (field names as in the Windows event):
     python scripts/wazuh_event_to_sample.py events.jsonl --list
     python scripts/wazuh_event_to_sample.py events.jsonl --pick 3 --out tests/samples/<id>/positive/name.json

2. Anonymized input lines for a log test harness, one event per line (the original agent event, field "full_log"):
     python scripts/wazuh_event_to_sample.py events.jsonl --picks 3,6,10 --logtest-out tests/wazuh/name.jsonl

events.jsonl holds one archives.json line per event, extracted on the manager.
Flat samples keep only the fields listed in FIELD_MAPS. For logtest input, process and logon GUIDs and domain SIDs are
replaced with placeholders that stay consistent inside one event; the Sysmon provider GUID is a public constant and
is kept.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

# Wazuh eventdata key -> field name of the Windows event, per event ID
FIELD_MAPS = {
    "1": {
        "utcTime": "UtcTime",
        "image": "Image",
        "originalFileName": "OriginalFileName",
        "commandLine": "CommandLine",
        "currentDirectory": "CurrentDirectory",
        "user": "User",
        "integrityLevel": "IntegrityLevel",
        "parentImage": "ParentImage",
        "parentCommandLine": "ParentCommandLine",
    },
    "4698": {
        "subjectUserName": "SubjectUserName",
        "subjectDomainName": "SubjectDomainName",
        "taskName": "TaskName",
        "taskContent": "TaskContent",
    },
    "10": {
        "utcTime": "UtcTime",
        "sourceImage": "SourceImage",
        "targetImage": "TargetImage",
        "grantedAccess": "GrantedAccess",
        "callTrace": "CallTrace",
        "sourceUser": "SourceUser",
        "targetUser": "TargetUser",
    },
    "4720": {
        "subjectUserName": "SubjectUserName",
        "subjectDomainName": "SubjectDomainName",
        "targetUserName": "TargetUserName",
        "targetDomainName": "TargetDomainName",
        "samAccountName": "SamAccountName",
    },
    "4732": {
        "subjectUserName": "SubjectUserName",
        "subjectDomainName": "SubjectDomainName",
        "targetUserName": "TargetUserName",
        "targetDomainName": "TargetDomainName",
        "targetSid": "TargetSid",
        "memberSid": "MemberSid",
    },
}
CHANNELS = {"1": "Sysmon", "10": "Sysmon", "4698": "Security", "4720": "Security", "4732": "Security"}
# Values that Wazuh additionally HTML-escapes (the task XML)
HTML_ESCAPED = {"taskContent"}

SYSMON_PROVIDER_GUID = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
GUID_RE = re.compile(r"\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}")
DOMAIN_SID_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+")
SID_PLACEHOLDER = "S-1-5-21-1111111111-2222222222-3333333333"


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
    event_id = system.get("eventID")
    if event_id not in FIELD_MAPS or CHANNELS[event_id] not in system.get("channel", ""):
        raise ValueError("supported events: Sysmon 1 and Security 4698, 4720, 4732")
    sample = {"_note": note, "EventID": int(event_id), "Channel": system["channel"]}
    for source_key, field in FIELD_MAPS[event_id].items():
        if source_key in data:
            value = unescape(data[source_key])
            value = html.unescape(value) if source_key in HTML_ESCAPED else value
            sample[field] = DOMAIN_SID_RE.sub(SID_PLACEHOLDER, value)
    return sample


def anonymize_full_log(full_log: str) -> str:
    """Replace GUIDs and domain SIDs with stable placeholders; the result is still the same single-line JSON."""
    mapping: dict[str, str] = {}

    def replace_guid(match: re.Match) -> str:
        guid = match.group(0)
        if guid.lower() == SYSMON_PROVIDER_GUID:
            return guid
        if guid not in mapping:
            mapping[guid] = "{00000000-0000-4000-8000-%012d}" % (len(mapping) + 1)
        return mapping[guid]

    return DOMAIN_SID_RE.sub("S-1-5-21-1111111111-2222222222-3333333333", GUID_RE.sub(replace_guid, full_log))


def describe(events: list[dict]) -> None:
    for index, event in enumerate(events, 1):
        win = event["data"]["win"]
        data = win["eventdata"]
        event_id = win["system"].get("eventID")
        if event_id == "4698":
            detail = "task=" + unescape(data.get("taskName", "-"))
        elif event_id == "10":
            detail = ("source=" + unescape(data.get("sourceImage", "-"))[-44:] + " access=" + data.get("grantedAccess", "-"))
        elif event_id in ("4720", "4732"):
            detail = ("target=" + unescape(data.get("targetUserName", "-")) + " sid=" + data.get("targetSid", "-")
                      + " by=" + unescape(data.get("subjectUserName", "-")))
        else:
            detail = ("parent=" + unescape(data.get("parentImage") or "-")[-32:] + " cmd="
                      + unescape(data.get("commandLine") or "-")[:70])
        print(f"{index:3} eid={event_id:>4} {detail}")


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
