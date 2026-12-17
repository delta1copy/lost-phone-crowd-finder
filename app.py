#!/usr/bin/env python3
"""Lost Phone Crowd Finder - demo web server (stdlib http.server only).

Run:  python3 app.py            -> http://127.0.0.1:8765
      PORT=9000 python3 app.py  -> custom port

API
---
POST /api/devices                      {name}
    -> 201 {device_id, owner_key, device_secret, ...}  (shown once)
POST /api/devices/<id>/lost            {lost: true|false}
    header X-Owner-Key: <owner_key>
POST /api/sightings                    {rotating_id, lat, lon, helper_token}
GET  /api/devices/<id>/timeline        header X-Owner-Key: <owner_key>
GET  /api/health
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from finder import CrowdFinder, FinderError

ROOT = Path(__file__).resolve().parent
INDEX = (ROOT / "index.html").read_bytes()
MAX_BODY = 16 * 1024
finder = CrowdFinder()


class Handler(BaseHTTPRequestHandler):
    server_version = "CrowdFinderDemo/1.0"

    def log_message(self, fmt, *args):  # keep demo output clean
        pass

    # -- helpers ------------------------------------------------------- #
    def _send(self, status, body: bytes, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj).encode(), "application/json")

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise FinderError("request body too large", 413)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise FinderError("body must be JSON")
        if not isinstance(data, dict):
            raise FinderError("body must be a JSON object")
        return data

    def _owner_key(self) -> str:
        return self.headers.get("X-Owner-Key", "")

    # -- routes -------------------------------------------------------- #
    def do_GET(self):
        try:
            if self.path in ("/", "/index.html"):
                self._send(200, INDEX, "text/html; charset=utf-8")
            elif self.path == "/api/health":
                self._json(200, {"status": "ok"})
            elif self.path.startswith("/api/devices/") \
                    and self.path.endswith("/timeline"):
                device_id = self.path.split("/")[3]
                self._json(200, finder.timeline(device_id,
                                                self._owner_key()))
            else:
                self._json(404, {"error": "not found"})
        except FinderError as e:
            self._json(e.status, {"error": str(e)})

    def do_POST(self):
        try:
            if self.path == "/api/devices":
                data = self._body()
                self._json(201, finder.register_device(data.get("name", "")))
            elif self.path.startswith("/api/devices/") \
                    and self.path.endswith("/lost"):
                device_id = self.path.split("/")[3]
                data = self._body()
                self._json(200, finder.set_lost_mode(
                    device_id, self._owner_key(), data.get("lost", True)))
            elif self.path == "/api/sightings":
                data = self._body()
                self._json(201, finder.report_sighting(
                    data.get("rotating_id", ""), data.get("lat"),
                    data.get("lon"), data.get("helper_token", "")))
            else:
                self._json(404, {"error": "not found"})
        except FinderError as e:
            self._json(e.status, {"error": str(e)})


def main():
    port = int(os.environ.get("PORT", "8765"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Lost Phone Crowd Finder demo: http://127.0.0.1:{port}")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
