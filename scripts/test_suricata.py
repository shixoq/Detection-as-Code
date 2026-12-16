#!/usr/bin/env python3
"""Validate and replay declared Suricata fixtures in separate, fresh output directories.

Requires a locally installed Suricata executable; no live service or interface is used.
The manifest declares expected query names and alerts independently of the rule implementation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def dns_names(event: dict) -> list[str]:
    dns = event.get("dns") or {}
    if "queries" in dns:
        return [query["rrname"].rstrip(".").lower() for query in dns["queries"]]
    return [dns["rrname"].rstrip(".").lower()] if dns.get("rrname") else []


def check_eve(path: Path, fixture: dict, manifest: dict) -> dict:
    if manifest.get("protocol", "dns") == "http":
        return check_http_eve(path, fixture, manifest)
    requests, responses, alerts = Counter(), Counter(), Counter()
    events = Counter()
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            try:
                event = json.loads(line)
            except ValueError as error:
                raise ValueError(f"invalid EVE JSON on line {number}") from error
            event_type = event.get("event_type")
            events[event_type] += 1
            names = dns_names(event)
            if event_type == "dns":
                direction = (event.get("dns") or {}).get("type")
                if direction in ("query", "request"):
                    requests.update(names)
                elif direction in ("answer", "response"):
                    responses.update(names)
            if event_type == "alert":
                alert = event.get("alert") or {}
                if alert.get("signature_id") != manifest["sid"] or alert.get("rev") != manifest["revision"]:
                    raise ValueError(f"unexpected SID/revision: {alert.get('signature_id')}/{alert.get('rev')}")
                if (event.get("direction") != "to_server" or event.get("src_ip") != manifest["client_ip"]
                        or event.get("dest_ip") != manifest["server_ip"] or len(names) != 1):
                    raise ValueError("alert has unexpected direction, endpoints or DNS metadata")
                alerts.update(names)
    expected_requests = Counter(name.lower() for name in fixture["request_names"])
    expected_alerts = Counter(name.lower() for name in fixture["expected_alert_names"])
    if requests != expected_requests:
        raise ValueError(f"DNS request names/counts differ: expected {dict(expected_requests)}, got {dict(requests)}")
    if responses != expected_requests:
        raise ValueError(f"DNS response names/counts differ: expected {dict(expected_requests)}, got {dict(responses)}")
    if alerts != expected_alerts:
        raise ValueError(f"alert names/counts differ: expected {dict(expected_alerts)}, got {dict(alerts)}")
    return {"event_counts": dict(events), "requests": dict(requests),
            "responses": dict(responses), "alerts": dict(alerts)}


def check_http_eve(path: Path, fixture: dict, manifest: dict) -> dict:
    expected = {tx["url"]: tx for tx in fixture["transactions"]}
    if not expected or len(expected) != len(fixture["transactions"]):
        raise ValueError("HTTP fixture needs unique, nonempty transaction expectations")
    http_counts, alerts, events = Counter(), Counter(), Counter()
    transactions, records = {}, []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            try:
                event = json.loads(line)
            except ValueError as error:
                raise ValueError(f"invalid EVE JSON on line {number}") from error
            events[event.get("event_type")] += 1
            records.append(event)
            if event.get("event_type") != "http":
                continue
            http = event.get("http") or {}
            url = http.get("url")
            if url not in expected:
                raise ValueError(f"unexpected HTTP URL: {url}")
            tx = expected[url]
            if any(http.get(field) != tx[key] for field, key in (
                    ("http_method", "method"), ("status", "status"),
                    ("length", "length"), ("http_content_type", "content_type"))):
                raise ValueError(f"HTTP method/status/length/content type differs for {url}")
            # Suricata 8.0.8's HTTP logger does not add app_proto. The event
            # type and HTTP metadata already identify the parsed protocol.
            if "app_proto" in event and event["app_proto"] != "http":
                raise ValueError(f"HTTP event has unexpected app_proto: {event['app_proto']!r}")
            actual_endpoints = (event.get("src_ip"), event.get("dest_ip"))
            expected_endpoints = (manifest["client_ip"], manifest["server_ip"])
            if actual_endpoints != expected_endpoints:
                raise ValueError(f"HTTP event endpoints differ: expected {expected_endpoints}, "
                                 f"got {actual_endpoints} for {url}")
            if "flow_id" not in event or "tx_id" not in event:
                raise ValueError("HTTP event lacks transaction identity")
            key = (event["flow_id"], event["tx_id"])
            if key in transactions:
                raise ValueError("duplicate HTTP transaction identity")
            transactions[key] = url
            http_counts[url] += 1
    for event in records:
        if event.get("event_type") != "alert":
            continue
        info = event.get("alert") or {}
        if info.get("signature_id") != manifest["sid"] or info.get("rev") != manifest["revision"]:
            raise ValueError("unexpected HTTP alert SID/revision")
        if (event.get("direction") != "to_client" or event.get("app_proto") != "http"
                or event.get("src_ip") != manifest["server_ip"]
                or event.get("dest_ip") != manifest["client_ip"]):
            raise ValueError("HTTP alert has unexpected direction, protocol or endpoints")
        url = transactions.get((event.get("flow_id"), event.get("tx_id")))
        if url is None or (event.get("http") or {}).get("url") != url:
            raise ValueError("HTTP alert lacks matching transaction/URL metadata")
        alerts[url] += 1
    expected_alerts = Counter({url: tx["expected_alerts"] for url, tx in expected.items()
                               if tx["expected_alerts"]})
    if http_counts != Counter({url: 1 for url in expected}):
        raise ValueError(f"HTTP transaction counts differ: {dict(http_counts)}")
    if alerts != expected_alerts:
        raise ValueError(f"HTTP alert names/counts differ: expected {dict(expected_alerts)}, got {dict(alerts)}")
    return {"event_counts": dict(events), "http": dict(http_counts), "alerts": dict(alerts)}


def run_engine(command: list[str], directory: Path) -> None:
    directory.mkdir()
    try:
        process = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                 errors="replace", timeout=60, check=False)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"Suricata timed out; output directory: {directory}") from error
    log = directory / "engine.log"
    log.write_text(process.stdout + process.stderr, encoding="utf-8")
    if process.returncode:
        raise ValueError(f"Suricata returned {process.returncode}; see {log}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--manifest", default="tests/suricata/dns-long-hex-label/fixtures.json")
    parser.add_argument("--suricata", default="suricata", help="executable name or full path")
    parser.add_argument("--output", type=Path, help="new or empty directory; default: build/suricata-<UTC time>")
    args = parser.parse_args()
    root = args.root.resolve()
    binary = shutil.which(args.suricata)
    if binary is None:
        parser.error("Suricata is not installed or the executable is not on PATH; run on GW")
    manifest_path = root / args.manifest
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or not manifest.get("fixtures"):
        parser.error("expected a version 1 manifest with at least one fixture")
    if manifest.get("protocol", "dns") not in ("dns", "http"):
        parser.error("unsupported fixture protocol")
    config, rules = root / manifest["configuration"], root / manifest["rule_file"]
    if not config.is_file() or not rules.is_file():
        parser.error("configuration or rule file is missing from this checkout/bundle")
    for fixture in manifest["fixtures"]:
        packet_file = root / fixture["pcap"]
        if hashlib.sha256(packet_file.read_bytes()).hexdigest() != fixture["sha256"]:
            parser.error(f"fixture checksum mismatch: {packet_file}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = (args.output or root / "build" / f"suricata-{stamp}").resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error(f"output directory must be empty: {output}")
    report = {"manifest": args.manifest, "engine_version": None,
              "configuration_valid": False, "fixtures": [], "success": False}
    try:
        version_process = subprocess.run([binary, "-V"], capture_output=True, text=True,
                                         encoding="utf-8", errors="replace", timeout=15, check=False)
        version_text = version_process.stdout + version_process.stderr
        version = re.search(r"\b(\d+\.\d+\.\d+)\b", version_text)
        if version_process.returncode or version is None:
            raise ValueError("cannot identify Suricata version")
        report["engine_version"] = version.group(1)
        if version.group(1) != manifest["engine_version"]:
            raise ValueError(f"expected Suricata {manifest['engine_version']}, got {version.group(1)}")
        print(f"Suricata {version.group(1)}")
        check_directory = output / "configuration"
        run_engine([binary, "-T", "-c", str(config), "-S", str(rules),
                    "--init-errors-fatal", "-l", str(check_directory)], check_directory)
        report["configuration_valid"] = True
        print("PASS configuration and rule loading")
        for fixture in manifest["fixtures"]:
            directory = output / fixture["name"]
            result = {"name": fixture["name"], "success": False}
            report["fixtures"].append(result)
            run_engine([binary, "-c", str(config), "-S", str(rules), "--init-errors-fatal",
                        "--runmode", "single", "-k", "all", "-r", str(root / fixture["pcap"]),
                        "-l", str(directory)], directory)
            result.update(check_eve(directory / "eve.json", fixture, manifest))
            result["success"] = True
            traffic = (f"{len(fixture['transactions'])} HTTP transactions" if manifest.get("protocol") == "http"
                       else f"{len(fixture['request_names'])} DNS pairs")
            print(f"PASS {fixture['name']}: {traffic}, {sum(result['alerts'].values())} alerts")
        report["success"] = True
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        report["error"] = str(error)
        print(f"FAIL {error}")
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Report: {output / 'report.json'}")
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
