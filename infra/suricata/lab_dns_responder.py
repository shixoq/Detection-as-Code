#!/usr/bin/env python3
"""Answer lab-only UDP A queries under dac.test with a fixed documentation address.

Run on Kali: sudo python3 lab_dns_responder.py --bind <Kali-lab-IPv4>
No recursion, upstream requests, host-file access, or third-party packages are used.
The single uncompressed IN/A question is echoed; EDNS/additional records are not echoed.
Other parsed standard questions receive REFUSED. Invalid or unsupported question headers/names are ignored.
This temporary development endpoint is not a general-purpose DNS server.
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import struct

ZONE = "dac.test"
ANSWER = "192.0.2.123"


def answer_query(packet: bytes) -> tuple[bytes, str] | None:
    """Build a response for one standard, uncompressed question, or ignore the datagram."""
    if len(packet) < 12:
        return None
    query_id, flags, questions, _, _, _ = struct.unpack_from("!6H", packet)
    if flags & 0xF800 or questions != 1:  # no responses or nonstandard opcodes
        return None

    offset = 12
    labels = []
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            return None  # includes compressed question names
        try:
            labels.append(packet[offset:offset + length].decode("ascii"))
        except UnicodeDecodeError:
            return None
        offset += length
        if offset - 12 > 254:
            return None
    else:
        return None

    if offset - 12 > 255 or offset + 4 > len(packet):
        return None
    query_type, query_class = struct.unpack_from("!2H", packet, offset)
    question = packet[12:offset + 4]
    name = ".".join(labels)
    in_zone = name.lower() == ZONE or name.lower().endswith("." + ZONE)
    accepted = in_zone and query_type == 1 and query_class == 1

    response_flags = 0x8000 | (flags & 0x0100)  # response, preserve RD; recursion unavailable
    if accepted:
        response_flags |= 0x0400  # authoritative for this temporary test zone
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(ANSWER)
    else:
        response_flags |= 5  # REFUSED, no answer outside the supported zone/type
        answer = b""

    header = struct.pack("!6H", query_id, response_flags, 1, int(accepted), 0, 0)
    return header + question + answer, name


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bind", required=True, type=ipaddress.IPv4Address,
                        help="Kali's lab IPv4 address; do not bind to all interfaces")
    args = parser.parse_args()
    if args.bind.is_unspecified or args.bind.is_multicast or args.bind.is_loopback:
        parser.error("--bind must be a specific lab interface address")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        try:
            server.bind((str(args.bind), 53))
        except OSError as error:
            parser.exit(1, f"Cannot bind {args.bind}:53: {error}\n")
        print(f"UDP DNS ready on {args.bind}:53; *.{ZONE} A -> {ANSWER}; Ctrl+C to stop", flush=True)
        try:
            while True:
                packet, peer = server.recvfrom(4096)
                result = answer_query(packet)
                if result is None:
                    continue
                reply, name = result
                server.sendto(reply, peer)
                rcode = reply[3] & 0x0F
                print(f"{peer[0]}:{peer[1]} {name} rcode={rcode}", flush=True)
        except KeyboardInterrupt:
            print("DNS endpoint stopped", flush=True)


if __name__ == "__main__":
    main()
