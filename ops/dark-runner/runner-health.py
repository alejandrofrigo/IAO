#!/usr/bin/env python3
"""Read-only local health endpoint for the IAOGPT Tor onion service."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import time


class Handler(BaseHTTPRequestHandler):
    server_version = "IAOGPT-Runner-Health/1"

    def do_GET(self):
        if self.path not in ("/", "/health", "/health/ready"):
            self.send_error(404)
            return
        payload = {
            "service": "iaogpt-dark-p2p-runner",
            "status": "health_endpoint_online",
            "node_id": os.environ.get("IAOGPT_RUNNER_NODE_ID", "unprovisioned"),
            "transport": "tor-v3-onion",
            "github_runner": "not_attested_by_health_endpoint",
            "timestamp": int(time.time()),
        }
        body = json.dumps(payload, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("%s %s" % (self.log_date_time_string(), self.path.split("?", 1)[0]))


if __name__ == "__main__":
    host = os.environ.get("IAOGPT_HEALTH_BIND", "127.0.0.1")
    port = int(os.environ.get("IAOGPT_HEALTH_PORT", "8765"))
    HTTPServer((host, port), Handler).serve_forever()
