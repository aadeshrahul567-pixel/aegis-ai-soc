#!/usr/bin/env python3
"""SentinelAI Lightweight Linux Endpoint Log Collector (zero third-party dependencies)."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import urllib.request
from pathlib import Path

SUSPICIOUS_AUTH_RE = re.compile(r"(Failed password|Accepted (?:password|publickey)|sudo:|COMMAND=|useradd|usermod|Invalid user)", re.IGNORECASE)


def read_linux_auth_lines(limit: int = 25) -> list[dict]:
    events = []
    for log_path in ("/var/log/auth.log", "/var/log/secure"):
        p = Path(log_path)
        if p.exists() and os.access(p, os.R_OK):
            lines = p.read_text(errors="ignore").splitlines()[-250:]
            for line in reversed(lines):
                if SUSPICIOUS_AUTH_RE.search(line):
                    events.append({"source": "linux_secure", "message": line})
                    if len(events) >= limit:
                        return events
    # Fallback to journalctl if available
    try:
        out = subprocess.check_output(["journalctl", "-u", "ssh", "-u", "sshd", "-n", str(limit), "--no-pager"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            if line.strip():
                events.append({"source": "linux_journald", "message": line})
    except Exception:
        pass
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="Ship real Linux auth & process logs to SentinelAI")
    parser.add_argument("--url", default="https://aegis-ai-soc-production.up.railway.app", help="SentinelAI base URL")
    parser.add_argument("--tenant", default="acme-corp", help="Tenant ID")
    parser.add_argument("--token", default="", help="Optional collector token")
    args = parser.parse_args()

    hostname = socket.gethostname()
    events = read_linux_auth_lines(limit=25)
    for ev in events:
        ev["host"] = hostname

    if not events:
        events = [{"source": "endpoint:heartbeat", "event_type": "agent_heartbeat", "host": hostname, "message": "Linux agent heartbeat"}]

    payload = json.dumps({
        "hostname": hostname,
        "os_type": "Linux",
        "ip_address": socket.gethostbyname(hostname),
        "agent_version": "1.0.0",
        "tenant_id": args.tenant,
        "events": events,
    }).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if args.token:
        headers["X-Collector-Token"] = args.token

    req = urllib.request.Request(f"{args.url.rstrip('/')}/api/collectors/endpoint", data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:
        print(resp.read().decode("utf-8"))


if __name__ == "__main__":
    main()
