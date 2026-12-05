#!/usr/bin/env python3
"""SentinelAI Mobile Endpoint Collector for Android (Termux) — zero third-party dependencies."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import time
import urllib.request


def _cmd(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=5).strip()
    except Exception:
        return ""


def _device_name() -> str:
    model = _cmd(["getprop", "ro.product.model"])
    brand = _cmd(["getprop", "ro.product.brand"])
    if model:
        raw = f"{brand}-{model}" if brand and not model.lower().startswith(brand.lower()) else model
        return re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-") or socket.gethostname()
    return socket.gethostname() or "Android-Phone"


def _local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def collect_mobile_events(hostname: str, seen: set[str]) -> list[dict]:
    events: list[dict] = []
    android_ver = _cmd(["getprop", "ro.build.version.release"]) or "Android"
    sec_patch = _cmd(["getprop", "ro.build.version.security_patch"]) or "unknown"
    uname = _cmd(["uname", "-a"]) or os.name

    bat_raw = _cmd(["termux-battery-status"])
    battery_info = {}
    if bat_raw:
        try:
            battery_info = json.loads(bat_raw)
        except Exception:
            battery_info = {}

    boot_key = f"checkin:{hostname}:{sec_patch}"
    if boot_key not in seen:
        seen.add(boot_key)
        events.append(
            {
                "source": "mobile:android_termux",
                "event_type": "mobile_security_checkin",
                "host": hostname,
                "os_version": android_ver,
                "security_patch": sec_patch,
                "kernel": uname,
                "battery_pct": battery_info.get("percentage"),
                "plugged": battery_info.get("plugged"),
                "message": f"Android endpoint {hostname} (Android {android_ver}, patch {sec_patch}) connected",
            }
        )

    # Check non-loopback ESTABLISHED TCP sockets in /proc/net/tcp (if readable on device)
    try:
        with open("/proc/net/tcp", "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()[1:]
        for line in lines[:40]:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "01":
                continue
            rem_hex = parts[2]
            if ":" not in rem_hex:
                continue
            ip_hex, port_hex = rem_hex.split(":", 1)
            if len(ip_hex) != 8:
                continue
            b = bytes.fromhex(ip_hex)
            rem_ip = ".".join(str(x) for x in reversed(b))
            rem_port = int(port_hex, 16)
            if rem_ip.startswith(("127.", "0.")):
                continue
            key = f"tcp:{rem_ip}:{rem_port}"
            if key not in seen:
                seen.add(key)
                events.append(
                    {
                        "source": "mobile:network",
                        "event_type": "mobile_outbound_connection",
                        "host": hostname,
                        "dst_ip": rem_ip,
                        "dst_port": rem_port,
                        "message": f"Mobile outbound TCP session to {rem_ip}:{rem_port}",
                    }
                )
    except Exception:
        pass

    return events


def push_once(url: str, tenant: str, token: str, hostname: str, seen: set[str]) -> None:
    events = collect_mobile_events(hostname, seen)
    if not events:
        events = [
            {
                "source": "endpoint:heartbeat",
                "event_type": "agent_heartbeat",
                "host": hostname,
                "message": "Mobile agent heartbeat",
            }
        ]
    payload = json.dumps(
        {
            "hostname": hostname,
            "os_type": "Android",
            "ip_address": _local_ip(),
            "agent_version": "1.2.0",
            "tenant_id": tenant,
            "events": events,
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Collector-Token"] = token
    req = urllib.request.Request(f"{url.rstrip('/')}/api/collectors/endpoint", data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:
        print(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream Android/Termux endpoint telemetry to SentinelAI")
    parser.add_argument("--url", default="https://aegis-ai-soc-production.up.railway.app", help="SentinelAI base URL")
    parser.add_argument("--tenant", default="acme-corp", help="Tenant ID")
    parser.add_argument("--name", default="", help="Custom phone device name")
    parser.add_argument("--token", default="", help="Optional collector token")
    parser.add_argument("--watch", action="store_true", help="Continuously stream telemetry")
    parser.add_argument("--interval", type=int, default=30, help="Polling interval in seconds")
    args = parser.parse_args()

    hostname = args.name.strip() or _device_name()
    seen: set[str] = set()
    while True:
        try:
            push_once(args.url, args.tenant, args.token, hostname, seen)
        except Exception as exc:
            print(f"Mobile collector error: {exc}")
        if not args.watch:
            break
        time.sleep(max(10, args.interval))


if __name__ == "__main__":
    main()
