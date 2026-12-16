#!/usr/bin/env python3
"""Review and anonymize the eight captured lab HTTP PE cases.

Strictly accepts the fixed server/client exchange documented in http-pe-dev.md.
Preserves body bytes, segment lengths, sequence numbers, timestamps and ordering.
Rejects unrecognized HTTP data instead of anonymizing arbitrary captures.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import ipaddress
import json
import re
import struct
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def write_new_or_identical(path: Path, data: bytes) -> None:
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError(f"refusing to overwrite a different artifact: {path}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)


@dataclass
class Packet:
    record: bytes
    frame: bytes
    request: bool
    port: int
    seq: int
    flags: int
    payload_offset: int

    @property
    def payload(self) -> bytes:
        ip_end = 14 + struct.unpack_from("!H", self.frame, 16)[0]
        return self.frame[self.payload_offset:ip_end]


def read_capture(data: bytes) -> list[Packet]:
    if data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise ValueError("expected classic microsecond-resolution pcap")
    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    major, minor, zone, precision, snaplen, linktype = struct.unpack_from(endian + "HH4I", data, 4)
    if (major, minor, zone, precision, linktype) != (2, 4, 0, 0, 1) or not snaplen:
        raise ValueError("expected Ethernet pcap 2.4 without extra metadata")
    offset, packets = 24, []
    while offset < len(data):
        record = data[offset:offset + 16]
        _, usec, caplen, original = struct.unpack(endian + "4I", record)
        offset += 16
        frame = data[offset:offset + caplen]
        offset += caplen
        if caplen != original or len(frame) != caplen or caplen > snaplen or usec >= 1_000_000:
            raise ValueError("truncated packet or invalid timestamp")
        if len(frame) < 54 or frame[12:14] != b"\x08\x00":
            raise ValueError("expected Ethernet/IPv4/TCP")
        ip = frame[14:]
        ip_len = struct.unpack_from("!H", ip, 2)[0]
        fragment = struct.unpack_from("!H", ip, 6)[0]
        if (ip[0] != 0x45 or ip[9] != 6 or fragment & 0x3FFF or ip_len > len(ip)
                or ip_len < 40 or any(ip[ip_len:])):
            raise ValueError("unexpected IPv4 options, fragmentation, nonzero padding or length")
        tcp = ip[20:ip_len]
        tcp_len = (tcp[12] >> 4) * 4
        if not 20 <= tcp_len <= len(tcp):
            raise ValueError("invalid TCP header length")
        pseudo = ip[12:20] + b"\0\x06" + struct.pack("!H", len(tcp))
        if checksum(ip[:20]) or checksum(pseudo + tcp):
            raise ValueError("invalid original IPv4/TCP checksum; inspect before transformation")
        source, dest, seq = struct.unpack_from("!HHI", tcp)
        if (source == 8008) == (dest == 8008):
            raise ValueError("expected exactly one HTTP port 8008 endpoint")
        request = dest == 8008
        packets.append(Packet(record, frame, request, source if request else dest,
                              seq, tcp[13], 34 + tcp_len))
    return packets


def reassemble(packets: list[Packet], request: bool) -> bytes:
    selected = [p for p in packets if p.request == request]
    syn = [p for p in selected if p.flags & 2]
    fin = [p for p in selected if p.flags & 1]
    if len(syn) != 1 or len(fin) != 1 or any(p.flags & 4 for p in selected):
        raise ValueError("expected complete TCP connection with SYN/FIN and no reset")
    if syn[0].flags != (2 if request else 18):
        raise ValueError("unexpected TCP handshake flags")
    expected, body = (syn[0].seq + 1) & 0xFFFFFFFF, bytearray()
    for p in sorted((p for p in selected if p.payload), key=lambda p: p.seq):
        if p.seq != expected:
            raise ValueError("TCP payload gap, overlap, wrap or retransmission requires review")
        body.extend(p.payload)
        expected = (expected + len(p.payload)) & 0xFFFFFFFF
    if (fin[0].seq + len(fin[0].payload)) & 0xFFFFFFFF != expected:
        raise ValueError("unexpected final TCP sequence")
    return bytes(body)


def http_message(data: bytes) -> tuple[str, dict[str, str], bytes]:
    head, separator, body = data.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("missing HTTP header terminator")
    first, *lines = head.decode("ascii").split("\r\n")
    headers = {}
    for line in lines:
        key, colon, value = line.partition(":")
        if not colon or key.lower() in headers:
            raise ValueError("malformed or duplicate HTTP header")
        headers[key.lower()] = value.strip()
    if int(headers.get("content-length", 0)) != len(body) or "transfer-encoding" in headers:
        raise ValueError("unexpected HTTP body length/encoding")
    return first, headers, body


def prepare(capture: Path, root: Path) -> None:
    spec = importlib.util.spec_from_file_location("lab_http_pe", root / "infra/suricata/lab_http_pe_server.py")
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    data = capture.read_bytes()
    packets = read_capture(data)
    flows = defaultdict(list)
    for packet in packets:
        flows[packet.port].append(packet)
    if len(flows) != 8:
        raise ValueError("expected exactly eight development flows")
    clients, servers, client_macs, server_macs = set(), set(), set(), set()
    for p in packets:
        clients.add(p.frame[26:30] if p.request else p.frame[30:34])
        servers.add(p.frame[30:34] if p.request else p.frame[26:30])
        client_macs.add(p.frame[6:12] if p.request else p.frame[:6])
        server_macs.add(p.frame[:6] if p.request else p.frame[6:12])
    if any(len(values) != 1 for values in (clients, servers, client_macs, server_macs)):
        raise ValueError("expected one stable client/server and Ethernet identity pair")
    original_server = next(iter(servers))
    old_host = b"Host: " + str(ipaddress.IPv4Address(original_server)).encode() + b":8008"
    new_host = b"Host: 192.0.2.20:8008"
    if len(new_host) > len(old_host):
        raise ValueError("Host replacement would change TCP lengths")
    new_host = new_host.ljust(len(old_host), b" ")
    cases, tags, by_port = [], set(), {}
    for port, flow in flows.items():
        first, headers, request_body = http_message(reassemble(flow, True))
        match = re.fullmatch(r"(GET|POST) (/dac-pe/(h[0-9]{14})/([a-z0-9.\-]+)) HTTP/1.1", first)
        if match is None:
            raise ValueError("unexpected request line")
        method, url, tag, case = match.groups()
        tags.add(tag)
        expected_headers = {"host": str(ipaddress.IPv4Address(original_server)) + ":8008",
                            "user-agent": "dac-http-pe/1.0", "accept": "*/*"}
        if method == "GET" and case in server.CASES:
            expected_body, mime = server.CASES[case]
            if request_body:
                raise ValueError("unexpected GET body")
        elif method == "POST" and case == "neg5-upload" and request_body == server.PE:
            expected_headers.update({"content-type": "application/octet-stream", "content-length": "1024"})
            expected_body, mime = b"lab upload received\n", "text/plain"
        else:
            raise ValueError("unexpected method, case or upload payload")
        if headers != expected_headers:
            raise ValueError("request contains unexpected headers or identifying data")
        response, response_headers, body = http_message(reassemble(flow, False))
        if response != "HTTP/1.0 200 OK" or body != expected_body:
            raise ValueError("response differs from the declared development fixture")
        if (set(response_headers) != {"server", "date", "content-type", "content-length", "cache-control"}
                or not re.fullmatch(r"BaseHTTP/0\.6 Python/\d+\.\d+\.\d+", response_headers["server"])
                or not re.fullmatch(r"[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT", response_headers["date"])
                or response_headers["content-type"] != mime or response_headers["cache-control"] != "no-store"):
            raise ValueError("unexpected response headers")
        cases.append({"case": case, "url": url, "method": method, "status": 200,
                      "length": len(body), "content_type": mime,
                      "response_body_sha256": hashlib.sha256(body).hexdigest(),
                      "request_body_sha256": hashlib.sha256(request_body).hexdigest(),
                      "expected_alerts": int(case.startswith("dev"))})
        by_port[port] = case
    if len(tags) != 1 or {c["case"] for c in cases} != set(server.CASES) | {"neg5-upload"}:
        raise ValueError("missing cases, duplicate cases or mixed run tags")
    converted = []
    for p in packets:
        f = bytearray(p.frame)
        src, dst = ("192.0.2.10", "192.0.2.20") if p.request else ("192.0.2.20", "192.0.2.10")
        src_mac, dst_mac = ("020000000010", "020000000020") if p.request else ("020000000020", "020000000010")
        f[:6], f[6:12] = bytes.fromhex(dst_mac), bytes.fromhex(src_mac)
        f[26:30], f[30:34] = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
        payload = p.payload
        if p.request and payload:
            if payload.count(old_host + b"\r\n") != 1:
                raise ValueError("request header segmentation requires a separate reviewed transform")
            f[p.payload_offset:p.payload_offset + len(payload)] = payload.replace(old_host + b"\r\n", new_host + b"\r\n", 1)
        f[24:26], f[50:52] = b"\0\0", b"\0\0"
        struct.pack_into("!H", f, 24, checksum(bytes(f[14:34])))
        ip_end = 14 + struct.unpack_from("!H", f, 16)[0]
        pseudo = bytes(f[26:34]) + b"\0\x06" + struct.pack("!H", ip_end - 34)
        struct.pack_into("!H", f, 50, checksum(pseudo + bytes(f[34:ip_end])))
        if len(f) != len(p.frame):
            raise ValueError("frame length changed")
        converted.append((p, p.record + bytes(f)))
    manifest = {"schema_version": 1, "protocol": "http", "engine_version": "8.0.8",
                "configuration": "infra/suricata/replay.yaml", "rule_file": "rules/suricata/dac_http.rules",
                "sid": 9001002, "revision": 1, "client_ip": "192.0.2.10", "server_ip": "192.0.2.20",
                "run_tag": next(iter(tags)),
                "provenance": {"kind": "captured_lab_traffic", "source_sha256": hashlib.sha256(data).hexdigest(),
                               "source_bytes": len(data), "source_packets": len(packets),
                               "transform": "Replace Ethernet/IPv4 endpoints and HTTP Host. Pad Host with trailing spaces to preserve TCP byte lengths. Recompute IPv4/TCP checksums; preserve bodies, ports, TCP sequence numbers, timestamps and ordering."},
                "fixtures": []}
    outputs = []
    for label in ("mixed", "positive", "negative"):
        selected = [c for c in cases if label == "mixed" or bool(c["expected_alerts"]) == (label == "positive")]
        names = {c["case"] for c in selected}
        frames = [frame for p, frame in converted if by_port[p.port] in names]
        content = data[:24] + b"".join(frames)
        # Reparse and reassemble all outputs after checksum and endpoint transformation.
        output_flows = defaultdict(list)
        for p in read_capture(content):
            output_flows[p.port].append(p)
        for port, flow in output_flows.items():
            before = flows[port]
            if reassemble(flow, False) != reassemble(before, False):
                raise ValueError("response stream changed")
            expected_request = reassemble(before, True).replace(old_host + b"\r\n", new_host + b"\r\n", 1)
            if reassemble(flow, True) != expected_request:
                raise ValueError("request stream changed beyond the Host substitution")
        for identifier in clients | servers | client_macs | server_macs | {old_host}:
            if identifier in content:
                raise ValueError("original endpoint identifier remains in output")
        relative = f"tests/pcap/http-pe-download/{label}.pcap"
        manifest["fixtures"].append({"name": f"http-{label}", "pcap": relative,
                                     "sha256": hashlib.sha256(content).hexdigest(),
                                     "packets": len(frames), "transactions": selected})
        outputs.append((root / relative, content))
    outputs.append((root / "tests/suricata/http-pe-download/fixtures.json",
                    (json.dumps(manifest, indent=2) + "\n").encode()))
    for path, content in outputs:
        if path.exists() and path.read_bytes() != content:
            raise ValueError(f"refusing to overwrite a different artifact: {path}")
    for path, content in outputs:
        write_new_or_identical(path, content)
        print(f"Prepared {path.relative_to(root).as_posix()}: {len(content)} bytes")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("capture", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    try:
        prepare(args.capture, args.root.resolve())
    except (ValueError, struct.error, UnicodeError) as error:
        parser.exit(1, f"Cannot prepare fixtures: {error}\n")


if __name__ == "__main__":
    main()
