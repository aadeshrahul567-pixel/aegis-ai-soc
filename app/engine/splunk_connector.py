from __future__ import annotations

import json
import sqlite3
from typing import Any

import httpx

from app.db import record_audit, utc_now
from app.engine.detector import analyze_and_ingest
from app.security import decrypt_secret, encrypt_secret, mask_secret, safe_error_message, validate_outbound_url, validate_spl_query

SAMPLE_SPLUNK_EVENTS: list[dict[str, Any]] = [
    {
        "source": "WinEventLog:Security",
        "sourcetype": "WinEventLog:Security",
        "raw_log": {
            "EventCode": 4625,
            "event_type": "windows_failed_logon",
            "user": "svc-finance-admin@acme-corp.io",
            "host": "DC-CORP-01",
            "src_ip": "185.220.101.47",
            "failed_attempts": 36,
            "LogonType": 10,
            "splunk_index": "security",
        },
    },
    {
        "source": "WinEventLog:Security",
        "sourcetype": "WinEventLog:Security",
        "raw_log": {
            "EventCode": 4624,
            "event_type": "impossible_travel_logon",
            "user": "svc-finance-admin@acme-corp.io",
            "host": "DC-CORP-01",
            "src_ip": "91.214.124.88",
            "geo_distance_km": 8900,
            "travel_minutes": 11,
            "impossible_travel": True,
            "splunk_index": "security",
        },
    },
    {
        "source": "WinEventLog:Security",
        "sourcetype": "WinEventLog:Security",
        "raw_log": {
            "EventCode": 4688,
            "event_type": "process_create_powershell",
            "user": "svc-finance-admin@acme-corp.io",
            "host": "WS-FIN-099",
            "parent_process": "winword.exe",
            "process": "powershell.exe -NoP -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQ...",
            "remote_ip": "45.142.212.61",
            "splunk_index": "endpoint",
        },
    },
    {
        "source": "WinEventLog:Security",
        "sourcetype": "WinEventLog:Security",
        "raw_log": {
            "EventCode": 4663,
            "event_type": "fim_unauthorized_modification",
            "user": "svc-finance-admin@acme-corp.io",
            "host": "WS-FIN-099",
            "object_name": "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "command_line": "vssadmin.exe delete shadows /all /quiet",
            "splunk_index": "endpoint",
        },
    },
    {
        "source": "linux_secure",
        "sourcetype": "linux_secure",
        "raw_log": {
            "event_type": "ssh_bruteforce_and_sudo",
            "user": "deploy-ops",
            "host": "PROD-API-LINUX-02",
            "src_ip": "185.220.101.47",
            "failed_attempts": 54,
            "process": "sudo: deploy-ops : TTY=pts/1 ; COMMAND=/bin/bash",
            "splunk_index": "linux",
        },
    },
    {
        "source": "aws_cloudtrail",
        "sourcetype": "aws:cloudtrail",
        "raw_log": {
            "eventName": "AttachUserPolicy",
            "iam_user": "splunk-ingest-bot",
            "src_ip": "185.220.101.47",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
            "splunk_index": "cloud",
        },
    },
    {
        "source": "aws_cloudtrail",
        "sourcetype": "aws:cloudtrail",
        "raw_log": {
            "eventName": "GetObject",
            "iam_user": "splunk-ingest-bot",
            "s3_bucket": "corp-customer-vault-prod",
            "objects_downloaded": 2450,
            "src_ip": "104.244.76.19",
            "splunk_index": "cloud",
        },
    },
    {
        "source": "zeek_dns",
        "sourcetype": "stream:dns",
        "raw_log": {
            "event_type": "c2_beacon_detected",
            "host": "CI-BUILD-04",
            "dst_domain": "cdn-telemetry-sync.xyz",
            "beacon_interval_sec": 60,
            "beacon_jitter_pct": 1.5,
            "splunk_index": "network",
        },
    },
    {
        "source": "cicd",
        "sourcetype": "cicd:sbom",
        "raw_log": {
            "event_type": "package_postinstall_exec",
            "host": "CI-BUILD-04",
            "package": "auth-helper-utils@2.4.1",
            "command": "node -e require('./postinstall.js')",
            "splunk_index": "appsec",
        },
    },
    {
        "source": "WinEventLog:Security",
        "sourcetype": "WinEventLog:Security",
        "raw_log": {
            "EventCode": 10,
            "event_type": "process_access_lsass",
            "user": "svc-finance-admin@acme-corp.io",
            "host": "WS-FIN-099",
            "source_image": "C:\\ProgramData\\procdump64.exe",
            "target_image": "C:\\Windows\\System32\\lsass.exe",
            "sha256": "4c8a1f9e3b2d7a6c5e0f8d1b3a9c7e5f2d4b6a8c0e1f3d5b7a9c2e4f6d8b0a1c",
            "splunk_index": "endpoint",
        },
    },
]


def get_splunk_config(conn: sqlite3.Connection, include_secret: bool = False) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM splunk_config WHERE id = 1").fetchone()
    if not row:
        return {
            "mode": "simulated",
            "base_url": "https://splunk.corp.local:8089",
            "default_index": "security",
            "spl_query": 'search index=security OR index=endpoint (EventCode=4625 OR EventCode=4624 OR EventCode=4688 OR "sudo") | head 10',
            "verify_ssl": False,
            "has_token": False,
            "token_preview": "",
        }
    tok = decrypt_secret(row["api_token"] or "")
    preview = mask_secret(tok)
    out: dict[str, Any] = {
        "mode": row["mode"],
        "base_url": row["base_url"],
        "default_index": row["default_index"],
        "spl_query": row["spl_query"],
        "verify_ssl": bool(row["verify_ssl"]),
        "has_token": bool(tok),
        "token_preview": preview,
        "updated_at": row["updated_at"],
    }
    if include_secret:
        out["api_token"] = tok
    return out


def update_splunk_config(
    conn: sqlite3.Connection,
    mode: str,
    base_url: str,
    default_index: str,
    spl_query: str,
    verify_ssl: bool,
    api_token: str | None = None,
) -> dict[str, Any]:
    cur = get_splunk_config(conn, include_secret=True)
    validated_url = validate_outbound_url(base_url, require_https_in_prod=False)
    validated_spl = validate_spl_query(spl_query)
    raw_token = api_token.strip() if (api_token is not None and api_token.strip() != "") else cur.get("api_token", "")
    enc_token = encrypt_secret(raw_token)
    now = utc_now()
    conn.execute(
        """
        UPDATE splunk_config
        SET mode = ?, base_url = ?, default_index = ?, spl_query = ?, verify_ssl = ?, api_token = ?, updated_at = ?
        WHERE id = 1
        """,
        (mode, validated_url, default_index.strip(), validated_spl, int(verify_ssl), enc_token, now),
    )
    record_audit(conn, "SOC Admin", "SPLUNK_CONFIG_UPDATED", base_url, f"mode={mode}, index={default_index}")
    return get_splunk_config(conn, include_secret=False)


def _fetch_live_splunk_events(cfg: dict[str, Any], spl_query: str, limit: int) -> list[dict[str, Any]]:
    base = validate_outbound_url(cfg["base_url"], require_https_in_prod=False).rstrip("/")
    token = cfg.get("api_token", "")
    if not token:
        raise RuntimeError("Splunk API Bearer token is not configured.")
    query = validate_spl_query(spl_query)
    if not query.lower().startswith("search ") and not query.startswith("|"):
        query = f"search {query}"
    if "| head" not in query.lower():
        query = f"{query} | head {min(50, limit)}"

    with httpx.Client(verify=cfg.get("verify_ssl", True), timeout=15.0) as client:
        resp = client.post(
            f"{base}/services/search/jobs",
            headers={"Authorization": f"Bearer {token}"},
            data={"search": query, "exec_mode": "oneshot", "output_mode": "json", "count": str(limit)},
        )
        resp.raise_for_status()
        payload = resp.json()
        results = payload.get("results", [])[:limit]
        normalized = []
        for item in results:
            src = item.get("sourcetype") or item.get("source") or "splunk"
            raw_val = item.get("_raw")
            if isinstance(raw_val, str):
                try:
                    raw_obj: Any = json.loads(raw_val)
                except json.JSONDecodeError:
                    raw_obj = item
            else:
                raw_obj = item
            normalized.append({"source": src, "raw_log": raw_obj})
        return normalized


def pull_and_ingest_splunk(
    conn: sqlite3.Connection,
    spl_query: str | None = None,
    limit: int = 10,
    tenant_id: str = "acme-corp",
) -> dict[str, Any]:
    cfg = get_splunk_config(conn, include_secret=True)
    effective_query = validate_spl_query((spl_query or "").strip() or cfg["spl_query"])
    used_mode = cfg["mode"]
    fallback_note = ""

    events: list[dict[str, Any]] = []
    if cfg["mode"] == "live":
        try:
            events = _fetch_live_splunk_events(cfg, effective_query, limit)
        except Exception as exc:
            used_mode = "simulated_fallback"
            fallback_note = f"Live Splunk REST call failed ({safe_error_message(exc)}); replayed Splunk Enterprise lab events instead."
            events = SAMPLE_SPLUNK_EVENTS[:limit]
    else:
        events = SAMPLE_SPLUNK_EVENTS[:limit]

    ingested = []
    incident_ids = set()
    for ev in events:
        res = analyze_and_ingest(
            conn=conn,
            source=f"splunk:{ev['source']}",
            raw_log=ev["raw_log"],
            scenario_id="SPLUNK-LIVE-PULL" if used_mode == "live" else "SPLUNK-SIM-PULL",
            auto_correlate=True,
            auto_soar=False,
            tenant_id=tenant_id,
        )
        ingested.append(res)
        if res.get("incident_id"):
            incident_ids.add(res["incident_id"])

    record_audit(
        conn,
        "SplunkCollector",
        "SPLUNK_ALERTS_PULLED",
        tenant_id,
        f"mode={used_mode}, ingested={len(ingested)}, incidents={len(incident_ids)}",
    )
    return {
        "mode": used_mode,
        "fallback_note": fallback_note,
        "spl_query": effective_query,
        "tenant_id": tenant_id,
        "events_ingested": len(ingested),
        "incident_ids": sorted(incident_ids),
        "results": ingested,
    }


def test_splunk_connection(conn: sqlite3.Connection) -> dict[str, Any]:
    cfg = get_splunk_config(conn, include_secret=True)
    base = cfg["base_url"].rstrip("/")
    token = cfg.get("api_token", "")
    if not token:
        return {
            "ok": False,
            "mode": cfg["mode"],
            "error": "Splunk Bearer token is missing.",
            "hint": "Paste your Splunk REST API token and click Save Splunk Config (or use the Webhook/HEC URL for push events).",
        }
    try:
        with httpx.Client(verify=cfg.get("verify_ssl", True), timeout=12.0) as client:
            target = validate_outbound_url(f"{base}/services/server/info", require_https_in_prod=False)
            resp = client.get(
                target,
                headers={"Authorization": f"Bearer {token}"},
                params={"output_mode": "json"},
            )
            resp.raise_for_status()
            payload = resp.json()
            entry = (payload.get("entry") or [{}])[0].get("content", {})
            return {
                "ok": True,
                "mode": cfg["mode"],
                "server_name": entry.get("serverName", "splunk"),
                "version": entry.get("version", "unknown"),
                "message": f"Connected to Splunk ({entry.get('serverName', base)}, v{entry.get('version', '?')}).",
            }
    except Exception as exc:
        is_local = any(x in base.lower() for x in ("localhost", "127.0.0.1", ".local"))
        hint = (
            "Local Splunk URLs (.local / localhost) cannot be reached from Railway Cloud directly; expose port 8089 via Cloudflare Tunnel/ngrok or use Splunk Alert Webhooks."
            if is_local
            else "Verify the Splunk management port (:8089), TLS settings, firewall allowlist, and Bearer token."
        )
        return {"ok": False, "mode": cfg["mode"], "error": safe_error_message(exc), "hint": hint}
