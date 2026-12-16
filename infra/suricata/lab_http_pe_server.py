#!/usr/bin/env python3
"""Serve fixed PE-header development cases on a selected lab address.

Uses only the standard library. No filesystem serving or upstream requests.
The generated x64 image contains only `xor eax, eax; ret` and no imports.
It is a structural detection fixture; Windows execution has not been tested.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import re
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer


def pe_image(pe_offset: int = 0x80) -> bytes:
    """Construct a 1024-byte PE32+ fixture with one .text section."""
    image = bytearray(1024)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset:pe_offset + 4] = b"PE\0\0"
    coff = pe_offset + 4
    struct.pack_into("<HHIIIHH", image, coff, 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = coff + 20
    struct.pack_into("<H", image, optional, 0x20B)
    struct.pack_into("<I", image, optional + 4, 512)  # SizeOfCode
    struct.pack_into("<II", image, optional + 16, 0x1000, 0x1000)
    struct.pack_into("<Q", image, optional + 24, 0x140000000)
    struct.pack_into("<II", image, optional + 32, 0x1000, 0x200)
    struct.pack_into("<HH", image, optional + 40, 6, 0)  # OS version
    struct.pack_into("<HH", image, optional + 48, 6, 0)  # Subsystem version
    struct.pack_into("<II", image, optional + 56, 0x2000, 0x200)
    struct.pack_into("<HH", image, optional + 68, 3, 0x100)
    struct.pack_into("<QQQQ", image, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", image, optional + 108, 16)  # Empty data directories
    section = optional + 240
    struct.pack_into("<8sIIIIIIHHI", image, section, b".text\0\0\0", 3, 0x1000,
                     512, 512, 0, 0, 0, 0, 0x60000020)
    image[512:515] = b"\x31\xc0\xc3"
    return bytes(image)


PE = pe_image()
MZ_ONLY = b"MZ" + bytes(1022)
WRONG_OFFSET = bytearray(PE)
struct.pack_into("<I", WRONG_OFFSET, 0x3C, 0x90)
NO_MZ = b"ZZ" + PE[2:]
CASES = {
    "dev1.exe": (PE, "application/octet-stream"),
    "dev2.dat": (PE, "text/plain"),
    "dev3": (pe_image(0xC0), "application/octet-stream"),
    "neg1.exe": (b"ordinary text, not an executable\n", "application/octet-stream"),
    "neg2.bin": (MZ_ONLY, "application/octet-stream"),
    "neg3.bin": (bytes(WRONG_OFFSET), "application/octet-stream"),
    "neg4.bin": (NO_MZ, "application/octet-stream"),
}
PATH = re.compile(r"/dac-pe/(h[0-9]{14})/([a-z0-9.\-]+)")


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.0 closes each connection; each case has its own TCP flow.
    def log_message(self, format: str, *args) -> None:
        pass

    def reply(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        print(f"{self.command} {self.path} status={status} bytes={len(body)} "
              f"sha256={hashlib.sha256(body).hexdigest()}", flush=True)

    def do_GET(self) -> None:
        match = PATH.fullmatch(self.path)
        if match is None or match[2] not in CASES:
            self.reply(404, b"unknown lab case\n", "text/plain")
            return
        body, content_type = CASES[match[2]]
        self.reply(200, body, content_type)

    def do_POST(self) -> None:
        match = PATH.fullmatch(self.path)
        if match is None or match[2] != "neg5-upload":
            self.reply(404, b"unknown lab case\n", "text/plain")
            return
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length") != str(len(PE)):
            self.reply(400, b"expected a fixed-length lab PE upload\n", "text/plain")
            return
        # A stalled sender cannot block this development endpoint indefinitely.
        self.connection.settimeout(10)
        if self.rfile.read(len(PE)) != PE:
            self.reply(400, b"uploaded bytes differ from dev1\n", "text/plain")
            return
        self.reply(200, b"lab upload received\n", "text/plain")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bind", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--port", default=8008, type=int)
    args = parser.parse_args()
    if args.bind.is_unspecified or args.bind.is_multicast or args.bind.is_loopback:
        parser.error("--bind must be a specific lab interface address")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    with HTTPServer((str(args.bind), args.port), Handler) as server:
        print(f"Lab HTTP PE endpoint ready on {args.bind}:{args.port}; Ctrl+C to stop", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("HTTP endpoint stopped", flush=True)


if __name__ == "__main__":
    main()
