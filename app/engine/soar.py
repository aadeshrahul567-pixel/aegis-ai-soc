from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from app.db import json_loads, record_audit, utc_now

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
    for idx, step in enumerate(steps, start=1):
        ttype = step["target_type"]
        tlist = targets.get(ttype, [])
        if ttype == "notification":
            target_label = "SecOps Slack #incident-response & PagerDuty"
        elif tlist:
            target_label = ", ".join(tlist[:3])
        else:
            target_label = f"(no {ttype} entity extracted; policy standby)"

        if mode == "simulate_live" and tlist and ttype in ("user", "host", "iam_principal", "domain", "package"):
            prefix = "iam" if ttype == "iam_principal" else ttype
            for val in tlist:
                ekey = f"{prefix}:{val}"
                conn.execute(
                    """
                    INSERT INTO entity_states (entity_key, entity_type, display_name, status, details_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(entity_key) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
                    """,
                    (ekey, ttype, val, step["new_status"], json.dumps({"playbook_id": playbook_id}), now),
                )

        steps_log.append(
            {
                "step": idx,
                "action": step["action"],
                "target": target_label,
                "result": f"SIMULATED ({step['new_status'].upper()})" if mode == "simulate_live" else "DRY-RUN VALIDATED",
                "timestamp": now,
            }
        )

    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    status = "completed_live_sim" if mode == "simulate_live" else "completed_dry_run"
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

    if mode == "simulate_live":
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
