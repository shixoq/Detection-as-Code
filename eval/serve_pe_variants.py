#!/usr/bin/env python3
"""Serve the harmless lab PE image for evaluation scenarios N03 and N04.

Put this file and infra/suricata/lab_http_pe_server.py in the same directory on Kali.
    python3 serve_pe_variants.py --bind <Kali lab address>
"""
import argparse
import io
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from lab_http_pe_server import PE

packed = io.BytesIO()
with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("tool.exe", PE)
FILES = {"/eval/photo.jpg": (PE, "image/jpeg"), "/eval/pack.zip": (packed.getvalue(), "application/zip")}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in FILES:
            self.send_error(404)
            return
        body, content_type = FILES[self.path]
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


parser = argparse.ArgumentParser()
parser.add_argument("--bind", required=True)
parser.add_argument("--port", default=8008, type=int)
args = parser.parse_args()
with HTTPServer((args.bind, args.port), Handler) as server:
    print(f"Serving {', '.join(FILES)} on {args.bind}:{args.port}; Ctrl+C to stop", flush=True)
    server.serve_forever()
