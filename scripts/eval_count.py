#!/usr/bin/env python3
"""Count project detections in Wazuh logs for the stage 6 evaluation.

extract (on the manager, standard library only): reduce alerts and archives between two moments
    to a small file.
        sudo python3 eval_count.py extract --start 2026-12-27T09:00:00Z --end 2026-12-27T15:00:00Z --out /tmp/eval.jsonl.gz
count (in the repository, needs requirements.txt): run the Sigma rules over the extracted Windows
    events and count Wazuh alerts inside each window listed in runs.csv (id,start,end).
        python scripts/eval_count.py count build/eval.jsonl.gz --runs eval/runs.csv
Window ids that start with CALM are calm sessions; other ids are scenario ids from eval/scenarios.csv.
"""
import argparse
import collections
import csv
import datetime as dt
import gzip
import html
import json
import sys
from pathlib import Path

SYSMON, SECURITY = "Microsoft-Windows-Sysmon/Operational", "Security"
EVENTS = {(SYSMON, "1"), (SYSMON, "10"), (SECURITY, "4720"), (SECURITY, "4732"), (SECURITY, "4698")}
# detection name in scenarios.csv: (Sigma rule file, Wazuh rule ids)
DETECTIONS = {
    "powershell-encoded": ("proc_creation_win_powershell_encoded_command", ["150001"]),
    "whoami": ("proc_creation_win_whoami_exec", []),
    "local-user-dollar": ("win_security_local_user_created_dollar_name", ["150003"]),
    "local-admins": ("win_security_user_added_to_local_administrators", ["60154"]),  # built-in rule
    "scheduled-task": ("win_security_scheduled_task_suspicious_action", ["150002"]),
    "lsass-access": ("proc_access_win_lsass_memory_read", ["150004"]),
    "ssh-failures": (None, ["151001", "151002"]),
    "authorized-keys": (None, ["151003"]),
    "sudoers": (None, ["151004"]),
    "dns-hex-label": (None, ["153001"]),
    "http-pe": (None, ["153002"]),
}
WAZUH_IDS = {rule for _, ids in DETECTIONS.values() for rule in ids}
SYSMON_EVENT = {"proc_creation": "1", "proc_access": "10"}


def moment(text):
    text = text.strip().replace("Z", "+00:00")
    if text[-5] in "+-" and text[-3] != ":":
        text = text[:-2] + ":" + text[-2:]
    return dt.datetime.fromisoformat(text)


def log_lines(root, kind, prefix, day):
    base = root / kind / day.strftime("%Y") / day.strftime("%b") / f"ossec-{prefix}-{day:%d}.json"
    for path, opener in ((base, open), (Path(f"{base}.gz"), gzip.open)):
        if path.exists():
            with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
                yield from handle
            return
    print(f"warning: no {kind} file for {day}", file=sys.stderr)


def records(root, kind, prefix, start, end):
    day = start.date()
    while day <= end.date():
        for line in log_lines(root, kind, prefix, day):
            try:
                item = json.loads(line)
                when = moment(item["timestamp"])
            except (ValueError, KeyError):
                continue
            if start <= when <= end:
                yield when, item
        day += dt.timedelta(days=1)


def extract(args):
    start, end, root = moment(args.start), moment(args.end), Path(args.root)
    volume, kept = collections.Counter(), collections.Counter()
    with gzip.open(args.out, "wt", encoding="utf-8") as out:
        for when, item in records(root, "archives", "archive", start, end):
            agent = item.get("agent", {}).get("name", "?")
            volume[(when.strftime("%Y-%m-%dT%H:%M:00Z"), agent)] += 1
            win = (item.get("data") or {}).get("win") or {}
            system = win.get("system") or {}
            if (system.get("channel"), system.get("eventID")) in EVENTS:
                out.write(json.dumps({"src": "event", "t": when.isoformat(), "agent": agent, "channel": system["channel"],
                                      "id": system["eventID"], "data": win.get("eventdata") or {}}) + "\n")
                kept["events"] += 1
        for when, item in records(root, "alerts", "alerts", start, end):
            rule = item.get("rule", {}).get("id")
            if rule in WAZUH_IDS:
                out.write(json.dumps({"src": "alert", "t": when.isoformat(), "rule": rule,
                                      "agent": item.get("agent", {}).get("name", "?")}) + "\n")
                kept["alerts"] += 1
        for (minute, agent), number in sorted(volume.items()):
            out.write(json.dumps({"src": "volume", "t": minute, "agent": agent, "n": number}) + "\n")
    print(f"archived events read: {sum(volume.values())}, Windows events kept: {kept['events']}, "
          f"alerts kept: {kept['alerts']}")


def normalise(data, event_id):
    """Turn Wazuh eventdata into the field values that Sigma rules expect."""
    event = {"EventID": int(event_id)}
    for name, value in data.items():
        if isinstance(value, str):
            value = value.replace("\\\\", "\\")
            if name == "taskContent":
                value = html.unescape(html.unescape(value))
        elif isinstance(value, (dict, list)):
            value = json.dumps(value)
        event[name] = value
    return event


def count(args):
    repo = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo / "tests"))
    from run_tests import RULES, matches

    queries = {name: query for name, query in RULES.values()}
    opener = gzip.open if args.extract.endswith(".gz") else open
    with opener(args.extract, "rt", encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle]
    for row in rows:
        row["when"] = moment(row["t"])
    with open(args.runs, encoding="utf-8-sig", newline="") as handle:
        runs = [r for r in csv.DictReader(handle) if r["id"]]
    with open(repo / "eval" / "scenarios.csv", encoding="utf-8", newline="") as handle:
        scenarios = {r["id"]: r for r in csv.DictReader(handle)}

    calm_hours, calm_events, calm = 0.0, collections.Counter(), collections.Counter()
    print("id | expected | Sigma matches | Wazuh alerts | result")
    for run in runs:
        start, end = moment(run["start"]), moment(run["end"])
        inside = [r for r in rows if start <= r["when"] <= end]
        sigma, wazuh = collections.Counter(), collections.Counter()
        for row in inside:
            if row["src"] == "alert":
                wazuh[row["rule"]] += 1
            elif row["src"] == "event":
                event = normalise(row["data"], row["id"])
                for name, query in queries.items():
                    source = next((v for k, v in SYSMON_EVENT.items() if name.startswith(k)), None)
                    if source and (row["channel"] != SYSMON or row["id"] != source):
                        continue
                    if not source and row["channel"] != SECURITY:
                        continue
                    if matches(query, event):
                        sigma[name] += 1
        if run["id"].startswith("CALM"):
            calm_hours += (end - start).total_seconds() / 3600
            for row in inside:
                if row["src"] == "volume":
                    calm_events[row["agent"]] += row["n"]
            calm.update({f"Sigma {k}": v for k, v in sigma.items()})
            calm.update({f"Wazuh {k}": v for k, v in wazuh.items()})
            continue
        scenario = scenarios[run["id"]]
        expected = scenario["expected_rule"]
        if expected:
            rule, ids = DETECTIONS[expected]
            parts = []
            if rule:
                parts.append("Sigma " + ("hit" if sigma[rule] else "miss"))
            if ids:
                parts.append("Wazuh " + ("hit" if any(wazuh[i] for i in ids) else "miss"))
            result = ", ".join(parts)
        else:
            result = "unexpected detection" if sigma or wazuh else "no project detection (as expected)"
        print(f"{run['id']} | {expected or '-'} | {dict(sigma) or '-'} | {dict(wazuh) or '-'} | {result}")
    missing = [i for i in scenarios if i not in {r["id"] for r in runs}]
    print(f"\nScenarios without a window: {', '.join(missing) or 'none'}")
    print(f"Calm sessions: {calm_hours:.2f} h, events by agent: {dict(calm_events)}")
    print(f"Calm detections: {dict(calm) or 'none'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("extract")
    one.add_argument("--start", required=True)
    one.add_argument("--end", required=True)
    one.add_argument("--out", required=True)
    one.add_argument("--root", default="/var/ossec/logs")
    one.set_defaults(run=extract)
    two = commands.add_parser("count")
    two.add_argument("extract")
    two.add_argument("--runs", default="eval/runs.csv")
    two.set_defaults(run=count)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
