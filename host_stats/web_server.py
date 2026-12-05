"""
Lightweight HTTP + Web UI Server for host_stats (http://127.0.0.1:8765/).
Serves the interactive Menu-Bar Pill & Diagnostic Popover UI at '/' and
real-time Windows + PCP JSON telemetry at '/api/stats'.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from .collector import HostTelemetryCollector

_COLLECTOR = HostTelemetryCollector(history_len=60)
_UI_PATH = Path(__file__).resolve().parent / "ui" / "index.html"


class StatsHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/api/stats"):
            payload = json.dumps(_COLLECTOR.sample()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path in ("/", "/index.html"):
            html = _UI_PATH.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="host_stats Web UI & JSON telemetry server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    srv = HTTPServer((args.host, args.port), StatsHandler)
    print(f"host_stats live UI listening on http://{args.host}:{args.port}/")
    srv.serve_forever()


if __name__ == "__main__":
    main()
