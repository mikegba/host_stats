"""
Lightweight HTTP + Dual-App Web UI Server for host_stats (http://127.0.0.1:8765/).
Serves:
- App 1 ('/' and '/index.html'): Interactive Menu-Bar Pill & Diagnostic Popover Flyouts
- App 2 ('/slo' and '/health'): 9-Band Good-Minute SLO & Impact-First Health Dashboard
- Telemetry API ('/api/stats'): Real-time Windows + PCP JSON telemetry for both apps
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from .collector import create_collector

_COLLECTOR = create_collector(history_len=3600)
_COLLECTOR_LOCK = threading.Lock()
_UI_DIR = Path(__file__).resolve().parent / "ui"
_UI_PILL_PATH = _UI_DIR / "index.html"
_UI_SLO_PATH = _UI_DIR / "slo.html"


class ResilientThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class StatsHandler(BaseHTTPRequestHandler):
    def _safe_write(self, status: int, content_type: str, body: bytes) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            # No Access-Control-Allow-Origin: both UIs are same-origin, and a wildcard would let
            # any web page in the user's browser read /api/stats (process command lines, users,
            # sockets) from this local server.
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            # Client closed or aborted an in-flight fetch (e.g., rapid dropdown change)
            pass

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        clean_path = parsed.path
        try:
            if clean_path.startswith("/api/stats"):
                qs = parse_qs(parsed.query)
                try:
                    window_sec = int(qs.get("window", ["60"])[0])
                except (ValueError, IndexError):
                    window_sec = 60
                with _COLLECTOR_LOCK:
                    snap = _COLLECTOR.sample(window_sec=window_sec)
                payload = json.dumps(snap).encode("utf-8")
                self._safe_write(200, "application/json", payload)
            elif clean_path in ("/", "/index.html", "/pill"):
                html = _UI_PILL_PATH.read_bytes()
                self._safe_write(200, "text/html; charset=utf-8", html)
            elif clean_path in ("/slo", "/slo.html", "/health"):
                html = _UI_SLO_PATH.read_bytes()
                self._safe_write(200, "text/html; charset=utf-8", html)
            elif clean_path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            pass

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="host_stats Dual-App Web UI & JSON telemetry server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    srv = ResilientThreadingHTTPServer((args.host, args.port), StatsHandler)
    print(f"host_stats App 1 (Menu-Bar Pill & Flyouts) listening on http://{args.host}:{args.port}/")
    print(f"host_stats App 2 (9-Band Good-Minute SLO Dashboard) listening on http://{args.host}:{args.port}/slo")
    srv.serve_forever()


if __name__ == "__main__":
    main()
