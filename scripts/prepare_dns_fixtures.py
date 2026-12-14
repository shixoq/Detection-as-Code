#!/usr/bin/env python3
"""Prepare captured DNS development fixtures, preserving DNS bytes and timestamps.

This deliberately accepts only the reviewed lab responder's classic Ethernet/IPv4/UDP capture:
one uncompressed IN/A question, and a response with one A answer pointing to 192.0.2.123.
It rejects other traffic instead of attempting general-purpose pcap anonymization.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import socket
import struct
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

CASES = {"neg1": False, "neg2": False, "neg3": False, "neg4": False,
         "dev1": True, "dev2": True, "dev3": True}
CLIENT_IP = socket.inet_aton("192.0.2.10")
SERVER_IP = socket.inet_aton("192.0.2.20")
CLIENT_MAC = bytes.fromhex("020000000010")
SERVER_MAC = bytes.fromhex("020000000020")


@dataclass
class Packet:
    record: bytes
    frame: bytes
    name: str
    case: str
    response: bool
    transaction: tuple


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def inspect_frame(record: bytes, frame: bytes) -> Packet:
    if len(frame) < 54 or frame[12:14] != b"\x08\x00":
        raise ValueError("only complete Ethernet/IPv4/UDP DNS frames are supported")
    ip = frame[14:]
    length, fragment = struct.unpack_from("!H", ip, 2)[0], struct.unpack_from("!H", ip, 6)[0]
    if ip[0] != 0x45 or ip[9] != 17 or fragment & 0x3FFF or length != len(ip):
        raise ValueError("IPv4 options, fragmentation, other protocols or padding are unsupported")
    if checksum(ip[:20]):
        raise ValueError("input IPv4 checksum is invalid")
    udp = ip[20:]
    src_port, dst_port, udp_length, udp_checksum = struct.unpack_from("!4H", udp)
    if udp_length != len(udp):
        raise ValueError("truncated UDP datagram")
    pseudo = ip[12:20] + b"\0\x11" + struct.pack("!H", udp_length)
    if udp_checksum and checksum(pseudo + udp):
        raise ValueError("input UDP checksum is invalid; investigate before anonymizing")
    dns = udp[8:]
    query_id, flags, questions, answers, authority, additional = struct.unpack_from("!6H", dns)
    response = bool(flags & 0x8000)
    if questions != 1 or authority or additional or answers != int(response):
        raise ValueError("unexpected DNS record counts")
    if flags not in ((0x8400, 0x8500) if response else (0, 0x0100)):
        raise ValueError("unexpected DNS flags")
    if (src_port != 53 if response else dst_port != 53):
        raise ValueError("DNS direction/port mismatch")
    offset, labels = 12, []
    while offset < len(dns):
        size = dns[offset]
        offset += 1
        if size == 0:
            break
        if size > 63 or offset + size > len(dns):
            raise ValueError("invalid or compressed question label")
        label = dns[offset:offset + size].decode("ascii")
        if any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-" for char in label):
            raise ValueError("unexpected character in a generated lab name")
        labels.append(label)
        offset += size
    else:
        raise ValueError("unterminated DNS question")
    if struct.unpack_from("!2H", dns, offset) != (1, 1):
        raise ValueError("only IN/A questions are supported")
    offset += 4
    name = ".".join(labels)
    markers = [label for label in labels if label in CASES]
    if len(markers) != 1 or not name.endswith(".dac.test"):
        raise ValueError("name is outside the declared development scenarios")
    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
              + socket.inet_aton("192.0.2.123")) if response else b""
    if dns[offset:] != answer:
        raise ValueError("unexpected DNS answer, trailing data or payload")
    client, server = (ip[16:20], ip[12:16]) if response else (ip[12:16], ip[16:20])
    client_port = dst_port if response else src_port
    transaction = (client, server, client_port, query_id, name)
    return Packet(record, frame, name, markers[0], response, transaction)


def anonymize(packet: Packet) -> bytes:
    frame = bytearray(packet.frame)
    source_ip, dest_ip = (SERVER_IP, CLIENT_IP) if packet.response else (CLIENT_IP, SERVER_IP)
    source_mac, dest_mac = (SERVER_MAC, CLIENT_MAC) if packet.response else (CLIENT_MAC, SERVER_MAC)
    frame[:6], frame[6:12] = dest_mac, source_mac
    frame[26:30], frame[30:34] = source_ip, dest_ip
    frame[24:26] = b"\0\0"
    struct.pack_into("!H", frame, 24, checksum(bytes(frame[14:34])))
    frame[40:42] = b"\0\0"
    pseudo = source_ip + dest_ip + b"\0\x11" + struct.pack("!H", len(frame) - 34)
    struct.pack_into("!H", frame, 40, checksum(pseudo + bytes(frame[34:])) or 0xFFFF)
    if frame[42:] != packet.frame[42:]:
        raise ValueError("DNS payload changed")
    return packet.record + bytes(frame)


def write_new_or_identical(path: Path, data: bytes) -> None:
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError(f"refusing to overwrite a different existing artifact: {path}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("capture", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    root = args.root.resolve()
    data = args.capture.read_bytes()
    if len(data) < 24 or data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        parser.error("expected classic microsecond-resolution pcap")
    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    version_major, version_minor, zone, precision, snaplen, linktype = struct.unpack_from(endian + "HH4I", data, 4)
    if (version_major, version_minor, zone, precision, linktype) != (2, 4, 0, 0, 1) or not snaplen:
        parser.error("expected plain Ethernet pcap 2.4 without extra header metadata")
    packets, offset = [], 24
    while offset < len(data):
        if offset + 16 > len(data):
            parser.error("truncated pcap record header")
        record = data[offset:offset + 16]
        _, usec, captured, original = struct.unpack(endian + "4I", record)
        offset += 16
        if usec >= 1_000_000 or captured != original or captured > snaplen or offset + captured > len(data):
            parser.error("invalid timestamp, snap length or truncated packet")
        try:
            packets.append(inspect_frame(record, data[offset:offset + captured]))
        except (ValueError, struct.error, UnicodeError) as error:
            parser.error(f"packet {len(packets) + 1}: {error}")
        offset += captured
    if len(packets) != 14:
        parser.error("expected the original seven-query, fourteen-packet development capture")
    identities = {packet.transaction[:2] for packet in packets}
    if len(identities) != 1:
        parser.error("expected exactly one client and one server")
    counts = Counter((packet.case, packet.response) for packet in packets)
    if counts != Counter({(case, response): 1 for case in CASES for response in (False, True)}):
        parser.error("expected one request and one response per declared case")
    if {p.transaction for p in packets if p.response} != {p.transaction for p in packets if not p.response}:
        parser.error("request/response transaction mismatch")
    observed_path = root / "tests/suricata/dns-long-hex-label/observed-dns-summary.jsonl"
    observed = [json.loads(line) for line in observed_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if {p.name for p in packets} != {row["names"][0] for row in observed}:
        parser.error("capture names differ from the recorded development observations")
    manifest = {
        "schema_version": 1,
        "engine_version": "8.0.8",
        "configuration": "infra/suricata/replay.yaml",
        "rule_file": "rules/suricata/dac_dns.rules",
        "sid": 9001001,
        "revision": 1,
        "client_ip": str(ipaddress.IPv4Address(CLIENT_IP)),
        "server_ip": str(ipaddress.IPv4Address(SERVER_IP)),
        "provenance": {
            "kind": "captured_lab_traffic",
            "source_sha256": hashlib.sha256(data).hexdigest(),
            "source_bytes": len(data),
            "source_packets": len(packets),
            "transform": "Replace Ethernet and IPv4 endpoints; recompute IPv4/UDP checksums. Preserve DNS bytes, ports, timestamps and packet order.",
        },
        "fixtures": [],
    }
    outputs = []
    for label, selected in (("mixed", packets),
                            ("positive", [p for p in packets if CASES[p.case]]),
                            ("negative", [p for p in packets if not CASES[p.case]])):
        relative = f"tests/pcap/dns-long-hex-label/{label}.pcap"
        content = data[:24] + b"".join(anonymize(packet) for packet in selected)
        requests = [p.name for p in selected if not p.response]
        manifest["fixtures"].append({
            "name": f"dns-{label}", "pcap": relative,
            "sha256": hashlib.sha256(content).hexdigest(), "packets": len(selected),
            "request_names": requests,
            "expected_alert_names": [p.name for p in selected if not p.response and CASES[p.case]],
        })
        outputs.append((root / relative, content))
    manifest_path = root / "tests/suricata/dns-long-hex-label/fixtures.json"
    outputs.append((manifest_path, (json.dumps(manifest, indent=2) + "\n").encode("utf-8")))
    for path, content in outputs:
        if path.exists() and path.read_bytes() != content:
            parser.error(f"refusing to overwrite a different existing artifact: {path}")
    for path, content in outputs:
        write_new_or_identical(path, content)
        print(f"Prepared {path.relative_to(root).as_posix()}: {len(content)} bytes")


if __name__ == "__main__":
    main()
