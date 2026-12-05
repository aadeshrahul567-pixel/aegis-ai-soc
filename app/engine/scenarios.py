from __future__ import annotations

import sqlite3
from typing import Any

from app.engine.detector import analyze_and_ingest

SCENARIOS: dict[str, dict[str, Any]] = {
    "SCN-IDENTITY-ATO": {
        "id": "SCN-IDENTITY-ATO",
        "name": "Identity Compromise: Credential Stuffing & Impossible Travel",
        "category": "identity",
        "industry_context": "FinTech / SaaS Enterprise SSO (Okta + Microsoft 365)",
        "summary": (
            "Adversary sprays leaked credentials from a Tor exit, bypasses MFA via push fatigue from a Frankfurt "
            "residential proxy 12 minutes after a San Francisco login, and creates an external inbox forwarding rule."
        ),
        "stages": [
            {
                "stage_name": "Stage 1: Credential Stuffing Spray",
                "source": "okta",
                "raw_log": {
                    "event_type": "user.authentication.auth_via_mfa_spray",
                    "user": "elena.rostova@acme-corp.io",
                    "src_ip": "185.220.101.47",
                    "city": "Amsterdam",
                    "country": "NL",
                    "failed_attempts": 48,
                    "user_agent": "python-requests/2.31",
                    "outcome": "FAILURE",
                },
            },
            {
                "stage_name": "Stage 2: Impossible Travel & MFA Fatigue Bypass",
                "source": "okta",
                "raw_log": {
                    "event_type": "user.session.start",
                    "user": "elena.rostova@acme-corp.io",
                    "src_ip": "91.214.124.88",
                    "city": "Frankfurt",
                    "country": "DE",
                    "previous_city": "San Francisco",
                    "geo_distance_km": 9140,
                    "travel_minutes": 12,
                    "impossible_travel": True,
                    "mfa_fatigue_pushes": 9,
                    "outcome": "SUCCESS",
                },
            },
            {
                "stage_name": "Stage 3: OAuth Persistence & External Mail Forwarding",
                "source": "entra_id",
                "raw_log": {
                    "event_type": "inbox_rule_and_oauth_consent",
                    "user": "elena.rostova@acme-corp.io",
                    "src_ip": "91.214.124.88",
                    "oauth_app": "M365-Backup-Sync-Unverified",
                    "forwarding_target": "audit-drop@proton-relay.ru",
                    "rule_name": "Archive_Wire_Transfers",
                },
            },
        ],
    },
    "SCN-ENDPOINT-RANSOM": {
        "id": "SCN-ENDPOINT-RANSOM",
        "name": "Endpoint Intrusion: Phishing -> Lateral Movement -> Ransomware Staging",
        "category": "endpoint",
        "industry_context": "Corporate Finance Workstation & File Server (CrowdStrike + Sysmon)",
        "summary": (
            "Finance analyst opens macro-laced invoice email, spawning encoded PowerShell contacting Cobalt Strike C2, "
            "dumps LSASS credentials, pivots via PsExec to FIN-FS01, and deletes Volume Shadow Copies."
        ),
        "stages": [
            {
                "stage_name": "Stage 1: Spearphishing Macro Execution",
                "source": "email_gateway",
                "raw_log": {
                    "event_type": "phishing_macro_attachment",
                    "sender": "billing-alert@invoice-portal-verify.top",
                    "recipient": "marcus.chen@acme-corp.io",
                    "user": "marcus.chen@acme-corp.io",
                    "host": "WS-FIN-042",
                    "attachment": "Q4_Overdue_Invoice_8821.xlsm",
                    "callback_domain": "invoice-portal-verify.top",
                },
            },
            {
                "stage_name": "Stage 2: Encoded PowerShell & C2 Loader",
                "source": "crowdstrike",
                "raw_log": {
                    "event_type": "process_rollup2",
                    "user": "marcus.chen@acme-corp.io",
                    "host": "WS-FIN-042",
                    "parent_process": "winword.exe",
                    "process": "powershell.exe -NoP -W Hidden -EncodedCommand JABjAD0ATgBlAHcALQ...",
                    "remote_ip": "45.142.212.61",
                    "sha256": "7d9f4a2e8b1c6d0f3a5e7c9b1d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f",
                },
            },
            {
                "stage_name": "Stage 3: LSASS Credential Dump",
                "source": "sysmon",
                "raw_log": {
                    "event_type": "process_access_lsass",
                    "user": "marcus.chen@acme-corp.io",
                    "host": "WS-FIN-042",
                    "source_image": "C:\\Users\\Public\\procdump64.exe",
                    "target_image": "C:\\Windows\\System32\\lsass.exe",
                    "sha256": "4c8a1f9e3b2d7a6c5e0f8d1b3a9c7e5f2d4b6a8c0e1f3d5b7a9c2e4f6d8b0a1c",
                },
            },
            {
                "stage_name": "Stage 4: SMB Lateral Movement & Shadow Copy Wipe",
                "source": "crowdstrike",
                "raw_log": {
                    "event_type": "lateral_movement_ransom_staging",
                    "user": "corp-svc-backup",
                    "host": "FIN-FS01",
                    "source_host": "WS-FIN-042",
                    "target_host": "FIN-FS01",
                    "command_line": "psexec.exe \\\\FIN-FS01 cmd /c vssadmin.exe delete shadows /all /quiet",
                    "remote_ip": "45.142.212.61",
                },
            },
        ],
    },
    "SCN-CLOUD-EXFIL": {
        "id": "SCN-CLOUD-EXFIL",
        "name": "Cloud Security: AWS IAM Privilege Escalation & S3 Exfiltration",
        "category": "cloud",
        "industry_context": "AWS Production Account (CloudTrail + S3 Data Plane)",
        "summary": (
            "Leaked CI IAM access key is abused from a Tor exit node to attach AdministratorAccess, assume a "
            "production data role, and exfiltrate 4,820 customer PII objects from S3."
        ),
        "stages": [
            {
                "stage_name": "Stage 1: IAM Policy Privilege Escalation",
                "source": "aws_cloudtrail",
                "raw_log": {
                    "eventName": "AttachUserPolicy",
                    "iam_user": "dev-ci-automation",
                    "src_ip": "185.220.101.47",
                    "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    "aws_region": "us-east-1",
                },
            },
            {
                "stage_name": "Stage 2: Cross-Account Prod Role Assumption",
                "source": "aws_cloudtrail",
                "raw_log": {
                    "eventName": "AssumeRole",
                    "iam_user": "dev-ci-automation",
                    "assumed_role": "arn:aws:iam::992817261100:role/ProdDataAdmin",
                    "src_ip": "185.220.101.47",
                    "mfa_authenticated": False,
                },
            },
            {
                "stage_name": "Stage 3: Bulk S3 Customer PII Exfiltration",
                "source": "aws_cloudtrail",
                "raw_log": {
                    "eventName": "GetObject",
                    "iam_role": "ProdDataAdmin",
                    "s3_bucket": "corp-customer-pii-prod",
                    "objects_downloaded": 4820,
                    "bytes_transferred_mb": 1940,
                    "src_ip": "104.244.76.19",
                },
            },
        ],
    },
    "SCN-SUPPLY-C2": {
        "id": "SCN-SUPPLY-C2",
        "name": "Network / AppSec: Malicious Dependency & C2 Beaconing",
        "category": "network_appsec",
        "industry_context": "CI/CD Build Fleet & Egress DNS Telemetry (npm + Zeek)",
        "summary": (
            "Developers pull trojanized dependency auth-helper-utils@2.4.1 whose postinstall script harvests .env "
            "secrets and establishes low-jitter HTTPS/DNS beaconing to cdn-telemetry-sync.xyz."
        ),
        "stages": [
            {
                "stage_name": "Stage 1: Malicious Package Post-Install Execution",
                "source": "cicd",
                "raw_log": {
                    "event_type": "package_postinstall_exec",
                    "host": "CI-RUNNER-07",
                    "repository": "payments-gateway-api",
                    "package": "auth-helper-utils@2.4.1",
                    "command": "node -e require('./lib/postinstall.js')",
                    "user": "svc-github-runner",
                },
            },
            {
                "stage_name": "Stage 2: Low-Jitter C2 DNS/HTTPS Beaconing",
                "source": "zeek_dns",
                "raw_log": {
                    "event_type": "c2_beacon_detected",
                    "host": "CI-RUNNER-07",
                    "query": "a9f81c2b.cdn-telemetry-sync.xyz",
                    "dst_domain": "cdn-telemetry-sync.xyz",
                    "beacon_interval_sec": 60,
                    "beacon_jitter_pct": 1.8,
                    "beacon_count": 34,
                },
            },
            {
                "stage_name": "Stage 3: .env Secret Harvesting & Exfiltration",
                "source": "cicd",
                "raw_log": {
                    "event_type": "secret_harvest_exfiltration",
                    "host": "CI-RUNNER-07",
                    "repository": "payments-gateway-api",
                    "accessed_files": [".env.production", "~/.aws/credentials"],
                    "dst_domain": "cdn-telemetry-sync.xyz",
                    "bytes_out": 48200,
                },
            },
        ],
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "category": s["category"],
            "industry_context": s["industry_context"],
            "summary": s["summary"],
            "stage_count": len(s["stages"]),
            "stages": [{"index": i, "stage_name": st["stage_name"], "source": st["source"]} for i, st in enumerate(s["stages"])],
        }
        for s in SCENARIOS.values()
    ]


def replay_scenario(
    conn: sqlite3.Connection,
    scenario_id: str,
    stage_index: int | None = None,
    auto_soar: bool = False,
    tenant_id: str = "acme-corp",
) -> dict[str, Any]:
    scn = SCENARIOS.get(scenario_id)
    if not scn:
        raise ValueError(f"Unknown scenario: {scenario_id}")

    stages = scn["stages"]
    if stage_index is not None:
        if stage_index < 0 or stage_index >= len(stages):
            raise ValueError(f"stage_index {stage_index} out of range (0..{len(stages) - 1})")
        selected = [stages[stage_index]]
    else:
        selected = stages

    results = []
    incident_ids = set()
    for st in selected:
        res = analyze_and_ingest(
            conn=conn,
            source=st["source"],
            raw_log=st["raw_log"],
            scenario_id=scenario_id,
            auto_correlate=True,
            auto_soar=auto_soar and (st == selected[-1]),
            tenant_id=tenant_id,
        )
        res["stage_name"] = st["stage_name"]
        results.append(res)
        if res.get("incident_id"):
            incident_ids.add(res["incident_id"])

    return {
        "scenario_id": scenario_id,
        "scenario_name": scn["name"],
        "stages_replayed": len(results),
        "incident_ids": sorted(incident_ids),
        "results": results,
    }


def seed_initial_demo_scenario(conn: sqlite3.Connection) -> None:
    count = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
    if count == 0:
        replay_scenario(conn, "SCN-IDENTITY-ATO", stage_index=None, auto_soar=False)
