#!/usr/bin/env python3
"""SentinelAI Lightweight Linux Endpoint Log Collector (zero third-party dependencies)."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

SUSPICIOUS_AUTH_RE = re.compile(
    r"(Failed password|Accepted (?:password|publickey)|sudo:|COMMAND=|useradd|usermod|Invalid user)",
    re.IGNORECASE,
)


def read_linux_auth_lines(seen: set[str], limit: int = 25) -> list[dict]:
    events = []
    for log_path in ("/var/log/auth.log", "/var/log/secure"):
        p = Path(log_path)
        if p.exists() and os.access(p, os.R_OK):
            lines = p.read_text(errors="ignore").splitlines()[-250:]
            for line in reversed(lines):
                if line in seen:
                    continue
                if SUSPICIOUS_AUTH_RE.search(line):
                    seen.add(line)
                    events.append({"source": "linux_secure", "message": line})
                    if len(events) >= limit:
                        return events
    try:
        out = subprocess.check_output(
            ["journalctl", "-u", "ssh", "-u", "sshd", "-n", str(limit), "--no-pager"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            if line.strip() and line not in seen:
                seen.add(line)
                events.append({"source": "linux_journald", "message": line})
    except Exception:
        pass
    return events


def push_once(url: str, tenant: str, token: str, seen: set[str]) -> None:
    hostname = socket.gethostname()
    events = read_linux_auth_lines(seen, limit=25)
    for ev in events:
        ev["host"] = hostname

    if not events:
        events = [{"source": "endpoint:heartbeat", "event_type": "agent_heartbeat", "host": hostname, "message": "Linux agent heartbeat"}]

    try:
        host_ip = socket.gethostbyname(hostname)
    except Exception:
        host_ip = "127.0.0.1"

    payload = json.dumps(
        {
            "hostname": hostname,
            "os_type": "Linux",
            "ip_address": host_ip,
            "agent_version": "1.2.0",
            "tenant_id": tenant,
            "events": events,
        }
    ).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Collector-Token"] = token

    req = urllib.request.Request(f"{url.rstrip('/')}/api/collectors/endpoint", data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310
        body = resp.read().decode("utf-8")
        print(body)
        try:
            parsed = json.loads(body)
            if parsed.get("device_status") == "isolated":
                print(f"[ISOLATION_DIRECTIVE_RECEIVED] Control plane marked {hostname} as ISOLATED.")
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream real Linux auth & process logs to SentinelAI")
    parser.add_argument("--url", default="https://aegis-ai-soc-production.up.railway.app", help="SentinelAI base URL")
    parser.add_argument("--tenant", default="acme-corp", help="Tenant ID")
    parser.add_argument("--token", default="", help="Optional collector token")
    parser.add_argument("--watch", action="store_true", help="Continuously stream new logs")
    parser.add_argument("--interval", type=int, default=30, help="Polling interval in seconds when --watch is used")
    args = parser.parse_args()

    seen: set[str] = set()
    while True:
        try:
            push_once(args.url, args.tenant, args.token, seen)
        except Exception as exc:
            print(f"Collector push error: {exc}")
        if not args.watch:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
