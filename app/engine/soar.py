from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

import httpx

from app.db import json_loads, record_audit, utc_now
from app.security import decrypt_secret, encrypt_secret, mask_secret, safe_error_message, validate_outbound_url

SEED_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "id": "PB-IDENTITY-LOCKDOWN",
        "name": "Enterprise Identity Compromise Containment",
        "trigger_category": "identity",
        "description": "Revokes active IdP/Okta sessions, forces MFA re-enrollment, disables malicious OAuth grants, and blocks attacker IP at WAF.",
        "auto_execute": 0,
        "enabled": 1,
        "steps": [
            {"action": "IdP: Revoke Active SSO & Refresh Tokens", "target_type": "user", "new_status": "locked"},
            {"action": "IdP: Revoke Third-Party OAuth App Grants & Inbox Rules", "target_type": "user", "new_status": "locked"},
            {"action": "Edge WAF: Block Anomalous Source IP", "target_type": "ip", "new_status": "blocked"},
            {"action": "ITSM / Slack: Page Identity Owner & Open P1 Ticket", "target_type": "notification", "new_status": "sent"},
        ],
    },
    {
        "id": "PB-ENDPOINT-ISOLATE",
        "name": "EDR Endpoint Isolation & Ransomware Kill-Switch",
        "trigger_category": "endpoint",
        "description": "Network-isolates compromised hosts via EDR, terminates PowerShell/credential-dumping trees, and blacklists malicious SHA256 hashes.",
        "auto_execute": 0,
        "enabled": 1,
        "steps": [
            {"action": "EDR: Network-Isolate Compromised Workstation/Server", "target_type": "host", "new_status": "isolated"},
            {"action": "EDR: Terminate Malicious Process Tree (PowerShell/LSASS Dumper)", "target_type": "host", "new_status": "isolated"},
            {"action": "EDR: Block Malicious SHA256 Globally Across Fleet", "target_type": "hash", "new_status": "quarantined"},
            {"action": "DFIR: Capture Volatile Memory & Notify Incident Commander", "target_type": "notification", "new_status": "sent"},
        ],
    },
    {
        "id": "PB-CLOUD-IAM-CONTAIN",
        "name": "AWS Cloud IAM & S3 Exfiltration Containment",
        "trigger_category": "cloud",
        "description": "Detaches escalated IAM policies, deactivates compromised access keys, revokes STS sessions, and enforces S3 bucket lockdown.",
        "auto_execute": 0,
        "enabled": 1,
        "steps": [
            {"action": "AWS IAM: Disable Compromised Access Key & Detach Admin Policy", "target_type": "iam_principal", "new_status": "quarantined"},
            {"action": "AWS STS: Inject Explicit Deny-All Policy Revision", "target_type": "iam_principal", "new_status": "quarantined"},
            {"action": "AWS S3: Enforce BlockPublicAcls & Restrict Bucket Policy", "target_type": "asset", "new_status": "locked"},
            {"action": "CloudSec: Snapshot CloudTrail Logs to Immutable Forensics Vault", "target_type": "notification", "new_status": "sent"},
        ],
    },
    {
        "id": "PB-NET-C2-SINKHOLE",
        "name": "C2 DNS Sinkhole & Supply-Chain Quarantine",
        "trigger_category": "network_appsec",
        "description": "Sinkholes C2 domains in enterprise DNS, drops egress C2 traffic, quarantines compromised CI/CD runners, and yanks malicious package.",
        "auto_execute": 0,
        "enabled": 1,
        "steps": [
            {"action": "DNS Firewall: Sinkhole Malicious C2 Domain", "target_type": "domain", "new_status": "sinkholed"},
            {"action": "CI/CD: Quarantine Compromised Build Runner & Rotate Secrets", "target_type": "host", "new_status": "isolated"},
            {"action": "Artifact Registry: Block & Quarantine Malicious Package Version", "target_type": "package", "new_status": "quarantined"},
            {"action": "AppSec: Trigger Emergency Secret Rotation & SBOM Audit", "target_type": "notification", "new_status": "sent"},
        ],
    },
    {
        "id": "PB-BRUTE-FORCE-INV",
        "name": "Brute-Force Investigation & IP Block",
        "trigger_category": "identity",
        "description": "Correlates failed SSH/IdP logon bursts from Splunk, verifies MFA logs, and blocks offending proxy/Tor exit IPs.",
        "auto_execute": 0,
        "enabled": 1,
        "steps": [
            {"action": "Splunk SPL: Query 24h Auth History for Targeted Account", "target_type": "user", "new_status": "active"},
            {"action": "Edge Firewall: Block Brute-Force Source IP", "target_type": "ip", "new_status": "blocked"},
            {"action": "IdP: Require Step-Up MFA Verification on Next Logon", "target_type": "user", "new_status": "locked"},
            {"action": "SOC Lead: Log Investigation Summary & Notify Owner", "target_type": "notification", "new_status": "sent"},
        ],
    },
    {
        "id": "PB-MALWARE-DETECTION",
        "name": "Malware Detection & PowerShell Triage",
        "trigger_category": "endpoint",
        "description": "Collects process lineage and file hashes for suspicious PowerShell/malware executions and quarantines host pending analyst sign-off.",
        "auto_execute": 0,
        "enabled": 1,
        "steps": [
            {"action": "EDR: Capture Process Tree & Command-Line Forensics", "target_type": "host", "new_status": "isolated"},
            {"action": "EDR: Quarantine Detected File Hash Across Endpoints", "target_type": "hash", "new_status": "quarantined"},
            {"action": "IAM: Rotate Kerberos/Session Tickets for Affected User", "target_type": "user", "new_status": "locked"},
            {"action": "IR Team: Escalate Malware Alert to Tier-2 Responder", "target_type": "notification", "new_status": "sent"},
        ],
    },
]


def seed_playbooks(conn: sqlite3.Connection) -> None:
    for pb in SEED_PLAYBOOKS:
        existing = conn.execute("SELECT id FROM playbooks WHERE id = ?", (pb["id"],)).fetchone()
        if not existing:
            conn.execute(
                """
                INSERT INTO playbooks (id, name, trigger_category, description, steps_json, auto_execute, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pb["id"],
                    pb["name"],
                    pb["trigger_category"],
                    pb["description"],
                    json.dumps(pb["steps"]),
                    pb["auto_execute"],
                    pb["enabled"],
                ),
            )


def list_playbooks(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM playbooks ORDER BY id").fetchall()
    return [
        {
            "id": r["id"],
            "name": r["name"],
            "trigger_category": r["trigger_category"],
            "description": r["description"],
            "steps": json_loads(r["steps_json"], []),
            "auto_execute": bool(r["auto_execute"]),
            "enabled": bool(r["enabled"]),
        }
        for r in rows
    ]


def _resolve_targets(conn: sqlite3.Connection, incident_id: str | None, alert_id: str | None) -> dict[str, list[str]]:
    entities: dict[str, list[str]] = {
        "user": [],
        "host": [],
        "ip": [],
        "domain": [],
        "hash": [],
        "iam_principal": [],
        "package": [],
        "asset": [],
    }
    raw_ent: dict[str, Any] = {}
    if incident_id:
        row = conn.execute("SELECT entities_json FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row:
            raw_ent = json_loads(row["entities_json"], {})
    elif alert_id:
        row = conn.execute("SELECT entities_json FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if row:
            raw_ent = json_loads(row["entities_json"], {})

    entities["user"] = raw_ent.get("users", [])
    entities["host"] = raw_ent.get("hosts", [])
    entities["ip"] = raw_ent.get("public_ips", []) or raw_ent.get("ips", [])
    entities["domain"] = raw_ent.get("domains", [])
    entities["hash"] = raw_ent.get("hashes", [])
    entities["iam_principal"] = raw_ent.get("iam_roles", [])
    entities["package"] = raw_ent.get("packages", [])
    entities["asset"] = raw_ent.get("assets", [])
    return entities


def list_soar_integrations(conn: Any, tenant_id: str = "") -> list[dict[str, Any]]:
    if tenant_id and tenant_id != "all":
        rows = conn.execute(
            "SELECT * FROM soar_integrations WHERE tenant_id IN (?, 'all') ORDER BY updated_at DESC",
            (tenant_id,),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM soar_integrations ORDER BY updated_at DESC").fetchall()
    return [
        {
            "id": r["id"],
            "tenant_id": r["tenant_id"],
            "kind": r["kind"],
            "name": r["name"],
            "webhook_url": r["webhook_url"],
            "has_auth_token": bool(r["auth_token_enc"]),
            "auth_token_preview": mask_secret(decrypt_secret(r["auth_token_enc"] or "")),
            "enabled": bool(r["enabled"]),
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def upsert_soar_integration(
    conn: Any,
    kind: str,
    name: str,
    webhook_url: str,
    tenant_id: str = "acme-corp",
    auth_token: str = "",
    enabled: bool = True,
    actor: str = "Security Engineer",
) -> dict[str, Any]:
    validated_url = validate_outbound_url(webhook_url)
    integ_id = f"SOAR-{kind.upper()}-{tenant_id.upper()[:10]}"
    now = utc_now()
    enc_tok = encrypt_secret(auth_token) if auth_token else ""
    conn.execute(
        """
        INSERT INTO soar_integrations (id, tenant_id, kind, name, webhook_url, auth_token_enc, enabled, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            webhook_url = excluded.webhook_url,
            auth_token_enc = CASE WHEN excluded.auth_token_enc != '' THEN excluded.auth_token_enc ELSE soar_integrations.auth_token_enc END,
            enabled = excluded.enabled,
            updated_at = excluded.updated_at
        """,
        (integ_id, tenant_id, kind, name.strip()[:80], validated_url, enc_tok, 1 if enabled else 0, now),
    )
    record_audit(conn, actor, "SOAR_INTEGRATION_SAVED", integ_id, f"kind={kind}, enabled={enabled}", tenant_id=tenant_id)
    rows = [r for r in list_soar_integrations(conn, tenant_id) if r["id"] == integ_id]
    return rows[0]


def _pick_adapter_kind(target_type: str) -> list[str]:
    if target_type == "notification":
        return ["slack_webhook", "generic_webhook"]
    if target_type in ("host", "package"):
        return ["edr_webhook", "generic_webhook"]
    if target_type in ("user", "iam_principal"):
        return ["iam_webhook", "generic_webhook"]
    return ["generic_webhook"]


def _dispatch_live_soar_step(
    conn: Any,
    tenant_id: str,
    playbook_id: str,
    incident_id: str | None,
    step: dict[str, Any],
    targets: list[str],
) -> tuple[bool, str]:
    kinds = _pick_adapter_kind(step["target_type"])
    placeholders = ",".join("?" for _ in kinds)
    row = conn.execute(
        f"""
        SELECT * FROM soar_integrations
        WHERE enabled = 1 AND tenant_id IN (?, 'all') AND kind IN ({placeholders})
        ORDER BY CASE WHEN kind = 'generic_webhook' THEN 1 ELSE 0 END ASC
        LIMIT 1
        """,
        (tenant_id, *kinds),
    ).fetchone()
    if not row or not row["webhook_url"]:
        return False, f"NO LIVE ADAPTER CONFIGURED -> SIMULATED ({step['new_status'].upper()})"

    url = validate_outbound_url(row["webhook_url"])
    tok = decrypt_secret(row["auth_token_enc"] or "")
    headers = {"Content-Type": "application/json"}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    payload: dict[str, Any]
    if row["kind"] == "slack_webhook":
        payload = {
            "text": f"[SentinelAI SOAR] Playbook `{playbook_id}` | Incident `{incident_id or 'N/A'}` | {step['action']} -> {', '.join(targets) or 'policy'}"
        }
    else:
        payload = {
            "playbook_id": playbook_id,
            "incident_id": incident_id,
            "tenant_id": tenant_id,
            "action": step["action"],
            "target_type": step["target_type"],
            "targets": targets,
            "desired_state": step["new_status"],
            "timestamp": utc_now(),
        }
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            return True, f"LIVE DISPATCHED via {row['kind']} (HTTP {resp.status_code})"
    except Exception as exc:
        return False, f"LIVE ADAPTER ERROR ({safe_error_message(exc)})"


def execute_playbook(
    conn: sqlite3.Connection,
    playbook_id: str,
    incident_id: str | None = None,
    alert_id: str | None = None,
    mode: str = "dry_run",
    target_override: dict[str, Any] | None = None,
    approved_by: str = "SOC Analyst",
) -> dict[str, Any]:
    pb_row = conn.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
    if not pb_row:
        raise ValueError(f"Playbook {playbook_id} not found")

    tenant_id = "acme-corp"
    if incident_id:
        inc_t = conn.execute("SELECT tenant_id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if inc_t:
            tenant_id = inc_t["tenant_id"]

    steps = json_loads(pb_row["steps_json"], [])
    targets = _resolve_targets(conn, incident_id, alert_id)
    if target_override:
        for k, v in target_override.items():
            if isinstance(v, list):
                targets[k] = v
            elif isinstance(v, str):
                targets[k] = [v]

    now = utc_now()
    steps_log: list[dict[str, Any]] = []
    mutating_mode = mode in ("simulate_live", "live")
    live_dispatched = 0
    for idx, step in enumerate(steps, start=1):
        ttype = step["target_type"]
        tlist = targets.get(ttype, [])
        if ttype == "notification":
            target_label = "SecOps Slack #incident-response & PagerDuty"
        elif tlist:
            target_label = ", ".join(tlist[:3])
        else:
            target_label = f"(no {ttype} entity extracted; policy standby)"

        if mutating_mode and tlist and ttype in ("user", "host", "iam_principal", "domain", "package"):
            prefix = "iam" if ttype == "iam_principal" else ttype
            for val in tlist:
                ekey = f"{prefix}:{val}"
                conn.execute(
                    """
                    INSERT INTO entity_states (entity_key, entity_type, display_name, status, details_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(entity_key) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
                    """,
                    (ekey, ttype, val, step["new_status"], json.dumps({"playbook_id": playbook_id, "mode": mode}), now),
                )

        if mode == "live":
            ok, res_msg = _dispatch_live_soar_step(conn, tenant_id, playbook_id, incident_id, step, tlist)
            if ok:
                live_dispatched += 1
        elif mode == "simulate_live":
            res_msg = f"SIMULATED ({step['new_status'].upper()})"
        else:
            res_msg = "DRY-RUN VALIDATED"

        steps_log.append(
            {
                "step": idx,
                "action": step["action"],
                "target": target_label,
                "result": res_msg,
                "timestamp": now,
            }
        )

    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    if mode == "live":
        status = "completed_live" if live_dispatched > 0 else "completed_live_fallback"
    elif mode == "simulate_live":
        status = "completed_live_sim"
    else:
        status = "completed_dry_run"
    approval_status = "approved"

    conn.execute(
        """
        INSERT INTO playbook_runs (
            id, playbook_id, playbook_name, incident_id, alert_id, mode, status,
            approval_status, approved_by, steps_log_json, executed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            playbook_id,
            pb_row["name"],
            incident_id,
            alert_id,
            mode,
            status,
            approval_status,
            approved_by,
            json.dumps(steps_log),
            now,
        ),
    )

    if mutating_mode:
        if incident_id:
            conn.execute(
                "UPDATE incidents SET status = 'contained', updated_at = ? WHERE id = ?",
                (now, incident_id),
            )
            conn.execute(
                """
                UPDATE alerts SET status = 'contained', updated_at = ?
                WHERE id IN (SELECT alert_id FROM incident_alerts WHERE incident_id = ?)
                """,
                (now, incident_id),
            )
        elif alert_id:
            conn.execute(
                "UPDATE alerts SET status = 'contained', updated_at = ? WHERE id = ?",
                (now, alert_id),
            )

    record_audit(
        conn,
        approved_by,
        "PLAYBOOK_EXECUTED",
        incident_id or alert_id or playbook_id,
        f"{pb_row['name']} executed in {mode} mode ({run_id})",
    )

    return {
        "run_id": run_id,
        "playbook_id": playbook_id,
        "playbook_name": pb_row["name"],
        "incident_id": incident_id,
        "alert_id": alert_id,
        "mode": mode,
        "status": status,
        "approval_status": approval_status,
        "approved_by": approved_by,
        "steps_log": steps_log,
        "executed_at": now,
    }


def execute_matching_playbook(
    conn: sqlite3.Connection, category: str, incident_id: str, alert_id: str, mode: str = "simulate_live"
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT id FROM playbooks WHERE trigger_category = ? AND enabled = 1 LIMIT 1", (category,)
    ).fetchone()
    if not row:
        return None
    return execute_playbook(conn, row["id"], incident_id=incident_id, alert_id=alert_id, mode=mode)
