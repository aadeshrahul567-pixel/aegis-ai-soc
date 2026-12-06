from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

import httpx

from app.db import record_audit, utc_now
from app.engine.detector import analyze_and_ingest
from app.security import decrypt_secret, encrypt_secret, mask_secret, safe_error_message

_KQL_FORBIDDEN = re.compile(r"^\s*\.(drop|delete|alter|ingest|set|create|append|clear)\b", re.IGNORECASE)


def _validate_kql(kql: str) -> str:
    cleaned = (kql or "").strip()
    if not cleaned:
        raise ValueError("KQL query cannot be empty.")
    if len(cleaned) > 1200 or _KQL_FORBIDDEN.search(cleaned):
        raise ValueError("Invalid or mutating KQL management command rejected.")
    return cleaned

SAMPLE_SENTINEL_EVENTS: list[dict[str, Any]] = [
    {
        "source": "microsoft_sentinel:SigninLogs",
        "raw_log": {
            "Table": "SigninLogs",
            "UserPrincipalName": "priya.nair@acme-corp.io",
            "user": "priya.nair@acme-corp.io",
            "IPAddress": "91.214.124.88",
            "src_ip": "91.214.124.88",
            "Location": "Frankfurt, DE",
            "geo_distance_km": 7400,
            "travel_minutes": 14,
            "impossible_travel": True,
            "RiskLevelDuringSignIn": "high",
            "ResultType": "0",
            "AppDisplayName": "Microsoft Graph Command Line Tools",
        },
    },
    {
        "source": "microsoft_sentinel:DeviceProcessEvents",
        "raw_log": {
            "Table": "DeviceProcessEvents",
            "DeviceName": "LAPTOP-ENG-031",
            "host": "LAPTOP-ENG-031",
            "AccountName": "priya.nair@acme-corp.io",
            "user": "priya.nair@acme-corp.io",
            "InitiatingProcessFileName": "winword.exe",
            "parent_process": "winword.exe",
            "ProcessCommandLine": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQ...",
            "process": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQ...",
            "SHA256": "7d9f4a2e8b1c6d0f3a5e7c9b1d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f",
            "RemoteIP": "45.142.212.61",
            "remote_ip": "45.142.212.61",
        },
    },
    {
        "source": "microsoft_sentinel:SecurityEvent",
        "raw_log": {
            "Table": "SecurityEvent",
            "EventID": 4698,
            "Computer": "LAPTOP-ENG-031",
            "host": "LAPTOP-ENG-031",
            "Account": "priya.nair@acme-corp.io",
            "user": "priya.nair@acme-corp.io",
            "event_type": "scheduled_task_created_persistence",
            "TaskName": "\\Microsoft\\Windows\\UpdateCheckSvc",
            "Command": "cmd.exe /c powershell -ep bypass C:\\ProgramData\\updater.ps1",
        },
    },
    {
        "source": "microsoft_sentinel:SecurityAlert",
        "raw_log": {
            "Table": "SecurityAlert",
            "AlertName": "Suspicious LSASS memory access detected by Defender for Endpoint",
            "CompromisedEntity": "LAPTOP-ENG-031",
            "host": "LAPTOP-ENG-031",
            "event_type": "process_access_lsass",
            "process": "procdump64.exe -accepteula -ma lsass.exe",
            "AlertSeverity": "High",
            "Tactics": "CredentialAccess",
        },
    },
    {
        "source": "microsoft_sentinel:AzureActivity",
        "raw_log": {
            "Table": "AzureActivity",
            "OperationNameValue": "Microsoft.Authorization/roleAssignments/write",
            "Caller": "svc-automation@acme-corp.io",
            "iam_user": "svc-automation@acme-corp.io",
            "CallerIpAddress": "185.220.101.47",
            "src_ip": "185.220.101.47",
            "event_type": "iam_privilege_escalation",
            "RoleDefinition": "Owner",
        },
    },
]


def get_sentinel_config(conn: sqlite3.Connection, include_secret: bool = False) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM sentinel_config WHERE id = 1").fetchone()
    if not row:
        return {
            "mode": "simulated",
            "azure_tenant_id": "",
            "client_id": "",
            "workspace_id": "",
            "kql_query": "SecurityAlert | union SecurityEvent | take 20",
            "has_secret": False,
            "secret_preview": "",
        }
    sec = decrypt_secret(row["client_secret"] or "")
    preview = mask_secret(sec)
    out: dict[str, Any] = {
        "mode": row["mode"],
        "azure_tenant_id": row["azure_tenant_id"],
        "client_id": row["client_id"],
        "workspace_id": row["workspace_id"],
        "kql_query": row["kql_query"],
        "has_secret": bool(sec),
        "secret_preview": preview,
        "updated_at": row["updated_at"],
    }
    if include_secret:
        out["client_secret"] = sec
    return out


def update_sentinel_config(
    conn: sqlite3.Connection,
    mode: str,
    azure_tenant_id: str,
    client_id: str,
    workspace_id: str,
    kql_query: str,
    client_secret: str | None = None,
) -> dict[str, Any]:
    cur = get_sentinel_config(conn, include_secret=True)
    safe_kql = _validate_kql(kql_query)
    raw_sec = client_secret.strip() if (client_secret is not None and client_secret.strip() != "") else cur.get("client_secret", "")
    enc_sec = encrypt_secret(raw_sec)
    now = utc_now()
    conn.execute(
        """
        UPDATE sentinel_config
        SET mode = ?, azure_tenant_id = ?, client_id = ?, workspace_id = ?, kql_query = ?, client_secret = ?, updated_at = ?
        WHERE id = 1
        """,
        (mode, azure_tenant_id.strip(), client_id.strip(), workspace_id.strip(), safe_kql, enc_sec, now),
    )
    record_audit(conn, "SOC Admin", "SENTINEL_CONFIG_UPDATED", workspace_id or "sentinel", f"mode={mode}")
    return get_sentinel_config(conn, include_secret=False)


def _fetch_live_sentinel_events(cfg: dict[str, Any], kql_query: str, limit: int) -> list[dict[str, Any]]:
    tid = cfg.get("azure_tenant_id", "")
    cid = cfg.get("client_id", "")
    sec = cfg.get("client_secret", "")
    wid = cfg.get("workspace_id", "")
    if not (tid and cid and sec and wid):
        raise RuntimeError("Microsoft Sentinel Azure Tenant ID, Client ID, Client Secret, and Workspace ID are all required for live mode.")

    with httpx.Client(timeout=25.0) as client:
        tok_resp = client.post(
            f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": cid,
                "client_secret": sec,
                "scope": "https://api.loganalytics.io/.default",
            },
        )
        tok_resp.raise_for_status()
        access_token = tok_resp.json()["access_token"]

        query = kql_query.strip()
        if "take " not in query.lower() and "limit " not in query.lower():
            query = f"{query} | take {limit}"

        la_resp = client.post(
            f"https://api.loganalytics.io/v1/workspaces/{wid}/query",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            json={"query": query},
        )
        la_resp.raise_for_status()
        tables = la_resp.json().get("tables", [])
        events: list[dict[str, Any]] = []
        for tbl in tables:
            cols = [c["name"] for c in tbl.get("columns", [])]
            for row in tbl.get("rows", [])[:limit]:
                rec = dict(zip(cols, row))
                src = f"microsoft_sentinel:{rec.get('Type') or rec.get('Table') or 'LogAnalytics'}"
                events.append({"source": src, "raw_log": rec})
        return events


def pull_and_ingest_sentinel(
    conn: sqlite3.Connection,
    kql_query: str | None = None,
    limit: int = 10,
    tenant_id: str = "acme-corp",
) -> dict[str, Any]:
    cfg = get_sentinel_config(conn, include_secret=True)
    effective_kql = _validate_kql((kql_query or "").strip() or cfg["kql_query"])
    used_mode = cfg["mode"]
    fallback_note = ""

    if cfg["mode"] == "live":
        try:
            events = _fetch_live_sentinel_events(cfg, effective_kql, limit)
        except Exception as exc:
            used_mode = "simulated_fallback"
            fallback_note = f"Live Microsoft Sentinel Log Analytics query failed ({safe_error_message(exc)}); replayed Sentinel lab events instead."
            events = SAMPLE_SENTINEL_EVENTS[:limit]
    else:
        events = SAMPLE_SENTINEL_EVENTS[:limit]

    ingested = []
    incident_ids = set()
    for ev in events:
        res = analyze_and_ingest(
            conn=conn,
            source=ev["source"],
            raw_log=ev["raw_log"],
            scenario_id="MS-SENTINEL-LIVE-PULL" if used_mode == "live" else "MS-SENTINEL-SIM-PULL",
            auto_correlate=True,
            auto_soar=False,
            tenant_id=tenant_id,
        )
        ingested.append(res)
        if res.get("incident_id"):
            incident_ids.add(res["incident_id"])

    record_audit(
        conn,
        "SentinelConnector",
        "MS_SENTINEL_PULLED",
        tenant_id,
        f"mode={used_mode}, ingested={len(ingested)}, incidents={len(incident_ids)}",
    )
    return {
        "mode": used_mode,
        "fallback_note": fallback_note,
        "kql_query": effective_kql,
        "tenant_id": tenant_id,
        "events_ingested": len(ingested),
        "incident_ids": sorted(incident_ids),
        "results": ingested,
    }


def ingest_sentinel_webhook(conn: sqlite3.Connection, payload: dict[str, Any], tenant_id: str = "acme-corp") -> dict[str, Any]:
    """Normalize an incoming Microsoft Sentinel Automation Rule / Azure Logic App webhook."""
    props = payload.get("object", {}).get("properties", payload.get("properties", payload))
    title = props.get("title") or props.get("AlertDisplayName") or "Microsoft Sentinel Webhook Alert"
    raw_norm = {
        "sentinel_title": title,
        "severity": props.get("severity", "High"),
        "tactics": props.get("additionalData", {}).get("tactics", props.get("tactics", [])),
        "description": props.get("description", ""),
        "entities": props.get("entities", []),
        "raw_payload": payload,
    }
    return analyze_and_ingest(
        conn=conn,
        source="microsoft_sentinel:webhook",
        raw_log=raw_norm,
        scenario_id="MS-SENTINEL-WEBHOOK",
        auto_correlate=True,
        auto_soar=False,
        tenant_id=tenant_id,
    )


def test_sentinel_connection(conn: sqlite3.Connection) -> dict[str, Any]:
    cfg = get_sentinel_config(conn, include_secret=True)
    if not all([cfg["azure_tenant_id"], cfg["client_id"], cfg["workspace_id"], cfg.get("client_secret")]):
        return {
            "ok": False,
            "mode": cfg["mode"],
            "error": "Missing Azure Tenant ID, Client ID, Workspace ID, or Client Secret.",
            "hint": "Fill in your Microsoft Entra App credentials and Log Analytics Workspace GUID, then save before testing.",
        }
    try:
        rows = _fetch_live_sentinel_events(cfg, "SecurityAlert | take 1", limit=1)
        return {
            "ok": True,
            "mode": cfg["mode"],
            "records": len(rows),
            "message": f"Authenticated to Azure Log Analytics workspace {cfg['workspace_id']} ({len(rows)} sample row(s)).",
        }
    except Exception as exc:
        return {
            "ok": False,
            "mode": cfg["mode"],
            "error": safe_error_message(exc),
            "hint": "Ensure the Entra App has Log Analytics Reader RBAC on the workspace and the client secret is valid.",
        }
