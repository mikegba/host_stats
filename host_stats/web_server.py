"""
Lightweight HTTP JSON Telemetry Server for host_stats (/api/stats).
Allows browser or WebView2 frontends to poll real-time Windows + PCP metrics.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from .collector import HostTelemetryCollector

_COLLECTOR = HostTelemetryCollector(history_len=60)


class StatsHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/api/stats"):
            payload = json.dumps(_COLLECTOR.sample()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="host_stats JSON telemetry server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    srv = HTTPServer((args.host, args.port), StatsHandler)
    print(f"host_stats telemetry API listening on http://{args.host}:{args.port}/api/stats")
    srv.serve_forever()


if __name__ == "__main__":
    main()
