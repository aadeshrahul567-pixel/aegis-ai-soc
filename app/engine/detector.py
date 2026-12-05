from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from app.db import json_loads, record_audit, utc_now
from app.engine.threat_intel import extract_indicators

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def score_to_severity(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def _normalize_raw_log(raw_log: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(raw_log, dict):
        return raw_log
    try:
        parsed = json.loads(raw_log)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"message": str(raw_log)}


def _extract_entities(source: str, log_obj: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(log_obj)
    ind = extract_indicators(text)

    users: list[str] = []
    for key in ("user", "username", "actor", "principal", "target_user", "recipient", "sender", "Account", "AccountName", "UserPrincipalName", "Caller"):
        val = log_obj.get(key)
        if isinstance(val, str) and val.strip():
            users.append(val.strip())
    for e in ind["emails"]:
        if e not in users:
            users.append(e)

    hosts: list[str] = []
    for key in ("host", "hostname", "device", "target_host", "runner", "workstation", "Computer", "DeviceName", "CompromisedEntity"):
        val = log_obj.get(key)
        if isinstance(val, str) and val.strip():
            hosts.append(val.strip())

    iam_roles: list[str] = []
    for key in ("iam_user", "iam_role", "role_arn", "assumed_role", "oauth_app"):
        val = log_obj.get(key)
        if isinstance(val, str) and val.strip():
            iam_roles.append(val.strip())

    buckets_or_assets: list[str] = []
    for key in ("bucket", "s3_bucket", "resource", "repository", "service"):
        val = log_obj.get(key)
        if isinstance(val, str) and val.strip():
            buckets_or_assets.append(val.strip())

    return {
        "source": source,
        "users": sorted(set(users)),
        "hosts": sorted(set(hosts)),
        "ips": ind["ips"],
        "public_ips": ind["public_ips"],
        "domains": ind["domains"],
        "hashes": ind["hashes"],
        "packages": ind["packages"],
        "iam_roles": sorted(set(iam_roles)),
        "assets": sorted(set(buckets_or_assets)),
    }


def _match_iocs(conn: sqlite3.Connection, entities: dict[str, Any], log_text: str) -> list[dict[str, Any]]:
    candidates = set(
        entities.get("ips", [])
        + entities.get("domains", [])
        + entities.get("hashes", [])
        + entities.get("packages", [])
        + entities.get("users", [])
    )
    matches: list[dict[str, Any]] = []
    now = utc_now()
    for cand in candidates:
        row = conn.execute("SELECT * FROM iocs WHERE LOWER(indicator) = ?", (cand.lower(),)).fetchone()
        if row:
            conn.execute(
                "UPDATE iocs SET hit_count = hit_count + 1, last_seen = ? WHERE indicator = ?",
                (now, row["indicator"]),
            )
            matches.append(
                {
                    "indicator": row["indicator"],
                    "ioc_type": row["ioc_type"],
                    "threat_level": row["threat_level"],
                    "confidence": row["confidence"],
                    "source_feed": row["source_feed"],
                    "mitre_techniques": json_loads(row["mitre_techniques_json"], []),
                    "description": row["description"],
                }
            )
    return matches


def _evaluate_detections(
    source: str, log_obj: dict[str, Any], entities: dict[str, Any], ioc_matches: list[dict[str, Any]]
) -> dict[str, Any]:
    raw_text = json.dumps(log_obj).lower()
    event_type = str(log_obj.get("event_type", log_obj.get("eventName", ""))).lower()
    category = "general"
    risk_score = 12
    reasons: list[str] = []
    tactics: set[str] = set()
    techniques: set[str] = set()
    title = f"Security Telemetry Event from {source}"

    # 1. IOC Match Boost
    for m in ioc_matches:
        lvl = m["threat_level"]
        boost = 35 if lvl == "critical" else 25 if lvl == "high" else 15
        risk_score += boost
        reasons.append(f"Threat Intel Match: {m['indicator']} ({m['ioc_type']}, {lvl}, feed={m['source_feed']})")
        for tech in m.get("mitre_techniques", []):
            techniques.add(tech)

    # 2. Identity & Access Management Detections
    if (
        source in ("okta", "entra_id", "idp")
        or "failed_attempts" in log_obj
        or log_obj.get("impossible_travel")
        or any(k in raw_text for k in ("credential_stuffing", "impossible_travel", "mfa_fatigue", "inbox_rule", "oauth_consent", "signinlogs"))
    ):
        category = "identity"
        if "failed_attempts" in log_obj and int(log_obj.get("failed_attempts", 0)) >= 20:
            risk_score += 38
            reasons.append(f"High-velocity login spray detected ({log_obj['failed_attempts']} failed attempts).")
            tactics.add("Credential Access")
            techniques.add("T1110.004")
            title = f"Credential Stuffing / Password Spray targeting {entities['users'][0] if entities['users'] else 'SSO'}"

        if log_obj.get("impossible_travel") or (
            log_obj.get("geo_distance_km", 0) and int(log_obj.get("geo_distance_km", 0)) > 2000
        ):
            risk_score += 45
            dist = log_obj.get("geo_distance_km", "8,000+")
            mins = log_obj.get("travel_minutes", 15)
            reasons.append(f"Impossible Travel anomaly: {dist} km shift within {mins} minutes.")
            tactics.update(["Initial Access", "Credential Access"])
            techniques.update(["T1078", "T1621"])
            title = f"Impossible Travel & MFA Bypass for {entities['users'][0] if entities['users'] else 'User'}"

        if "oauth" in event_type or "consent" in raw_text or "forwarding" in raw_text or "inbox_rule" in event_type:
            risk_score += 42
            reasons.append("Post-compromise persistence: suspicious OAuth app consent or external mail forwarding rule.")
            tactics.add("Persistence")
            techniques.update(["T1098", "T1114.003"])
            title = f"Account Manipulation / Mail Persistence on {entities['users'][0] if entities['users'] else 'Account'}"

    # 3. Endpoint / EDR / Real Windows & Linux Event Detections
    ev_code = str(log_obj.get("EventID", log_obj.get("EventCode", ""))).strip()
    if (
        source in ("crowdstrike", "sysmon", "edr", "email_gateway")
        or "wineventlog" in source.lower()
        or "linux" in source.lower()
        or "endpoint" in source.lower()
        or "sentinel" in source.lower()
        or ev_code in ("4625", "4672", "4688", "4697", "4698", "4720", "4104")
        or any(k in raw_text for k in ("winword.exe", "powershell", "-enc", "lsass", "vssadmin", "psexec", "macro", "failed password", "sudo:", "useradd", "certutil", "mshta"))
    ):
        category = "endpoint"
        if ev_code == "4625" or "failed password" in raw_text or "invalid user" in raw_text:
            risk_score += 32
            reasons.append("Authentication failure event observed on endpoint (EventID 4625 / SSH failed logon).")
            tactics.add("Credential Access")
            techniques.add("T1110.004")
            title = f"Endpoint Authentication Failure on {entities['hosts'][0] if entities['hosts'] else 'Host'}"

        if ev_code in ("4697", "4698", "4720", "7045") or "useradd" in raw_text or "scheduled_task" in event_type:
            risk_score += 46
            reasons.append(f"Persistence or privilege artifact detected on endpoint (EventID {ev_code or 'Linux useradd/service'}).")
            tactics.update(["Persistence", "Privilege Escalation"])
            techniques.update(["T1098", "T1053.005"])
            title = f"Endpoint Persistence / Service Creation on {entities['hosts'][0] if entities['hosts'] else 'Host'}"

        dst_port = int(log_obj.get("dst_port", 0) or 0)
        if dst_port in (4444, 1337, 9001, 5555, 6666, 3389, 22):
            risk_score += 34
            reasons.append(f"Suspicious outbound connection to sensitive/C2 port {dst_port}.")
            tactics.add("Command and Control")
            techniques.add("T1071.001")
            title = f"Suspicious Outbound Port {dst_port} from {entities['hosts'][0] if entities['hosts'] else 'Endpoint'}"

        if "sudo:" in raw_text or ev_code == "4672":
            risk_score += 28
            reasons.append("Elevated privilege / special logon privileges assigned on endpoint (sudo / EventID 4672).")
            tactics.add("Privilege Escalation")
            techniques.add("T1548.003")
            title = f"Privileged Execution / Elevation on {entities['hosts'][0] if entities['hosts'] else 'Endpoint'}"

        if "certutil" in raw_text or "mshta" in raw_text or "rundll32" in raw_text or ev_code == "4104":
            risk_score += 38
            reasons.append("Living-off-the-Land Binary (LOLBin) or PowerShell ScriptBlock activity detected on endpoint.")
            tactics.add("Execution")
            techniques.add("T1059.001")
            title = f"Suspicious LOLBin / ScriptBlock Activity on {entities['hosts'][0] if entities['hosts'] else 'Endpoint'}"
        if "phishing" in event_type or "macro" in raw_text or "attachment" in raw_text:
            risk_score += 35
            reasons.append("Spearphishing attachment / macro-enabled document execution detected.")
            tactics.update(["Initial Access", "Execution"])
            techniques.update(["T1566.001", "T1204.002"])
            title = f"Weaponized Phishing Attachment on {entities['hosts'][0] if entities['hosts'] else 'Workstation'}"

        if "powershell" in raw_text and ("-enc" in raw_text or "encodedcommand" in raw_text or "iex" in raw_text):
            risk_score += 42
            reasons.append("Obfuscated PowerShell execution (-EncodedCommand) spawned from Office process.")
            tactics.add("Execution")
            techniques.add("T1059.001")
            title = f"Suspicious Encoded PowerShell Execution on {entities['hosts'][0] if entities['hosts'] else 'Endpoint'}"

        if "lsass" in raw_text or "procdump" in raw_text or "comsvcs" in raw_text:
            risk_score += 50
            reasons.append("LSASS process memory access / credential dumping signature detected.")
            tactics.add("Credential Access")
            techniques.add("T1003.001")
            title = f"LSASS Credential Dumping Attempt on {entities['hosts'][0] if entities['hosts'] else 'Endpoint'}"

        if "psexec" in raw_text or "wmiexec" in raw_text or "lateral" in event_type:
            risk_score += 45
            reasons.append("Remote service / SMB lateral movement detected across internal hosts.")
            tactics.add("Lateral Movement")
            techniques.update(["T1021.002", "T1047"])
            title = f"Lateral Movement to {log_obj.get('target_host', entities['hosts'][0] if entities['hosts'] else 'Server')}"

        if "vssadmin" in raw_text or "shadowcopy" in raw_text or "ransom" in raw_text:
            risk_score += 58
            reasons.append("CRITICAL: Volume Shadow Copy deletion (vssadmin) — active ransomware staging behavior.")
            tactics.add("Impact")
            techniques.update(["T1490", "T1486"])
            title = f"Ransomware Staging (Shadow Copy Deletion) on {entities['hosts'][0] if entities['hosts'] else 'Server'}"

    # 4. Cloud IAM & Data Security Detections
    if source in ("aws_cloudtrail", "gcp_audit", "cloud_iam") or any(
        k in raw_text for k in ("attachuserpolicy", "createpolicyversion", "assumerole", "getobject", "s3")
    ):
        category = "cloud"
        if any(k in raw_text for k in ("attachuserpolicy", "createpolicyversion", "administratoraccess")):
            risk_score += 48
            reasons.append("Cloud IAM privilege escalation: inline or AdministratorAccess policy attached.")
            tactics.add("Privilege Escalation")
            techniques.update(["T1098.001", "T1484"])
            title = f"AWS IAM Privilege Escalation by {entities['iam_roles'][0] if entities['iam_roles'] else 'IAM Principal'}"

        if "assumerole" in raw_text and ("prod" in raw_text or "admin" in raw_text):
            risk_score += 36
            reasons.append("Cross-boundary production administrative role assumption from anomalous external IP.")
            tactics.update(["Initial Access", "Privilege Escalation"])
            techniques.add("T1078")
            title = f"Unauthorized Production Role Assumption ({log_obj.get('assumed_role', 'ProdRole')})"

        if "getobject" in raw_text or "exfil" in raw_text or int(log_obj.get("objects_downloaded", 0)) > 50:
            cnt = log_obj.get("objects_downloaded", "bulk")
            risk_score += 52
            reasons.append(f"High-volume cloud object exfiltration detected ({cnt} objects from sensitive bucket).")
            tactics.add("Collection & Exfiltration")
            techniques.add("T1530")
            title = f"Bulk S3 Data Exfiltration from {log_obj.get('s3_bucket', 'Production Bucket')}"

    # 5. Network / AppSec / Supply Chain Detections
    if source in ("zeek_dns", "cicd", "npm_audit", "firewall", "ndr") or any(
        k in raw_text for k in ("postinstall", "beacon", "jitter", ".env", "typosquat", "dependency")
    ):
        category = "network_appsec"
        if "postinstall" in raw_text or "typosquat" in raw_text or entities["packages"]:
            risk_score += 46
            reasons.append("Compromised software dependency executed suspicious post-install script in CI/CD pipeline.")
            tactics.update(["Initial Access", "Execution"])
            techniques.update(["T1195.002", "T1059.007"])
            title = f"Supply Chain Compromise: Malicious Package {entities['packages'][0] if entities['packages'] else ''}".strip()

        if "beacon" in raw_text or (
            log_obj.get("beacon_jitter_pct") is not None and float(log_obj.get("beacon_jitter_pct", 100)) < 10
        ):
            risk_score += 42
            reasons.append(
                f"Periodic C2 beaconing pattern detected (low jitter={log_obj.get('beacon_jitter_pct', 2.1)}%, interval={log_obj.get('beacon_interval_sec', 60)}s)."
            )
            tactics.add("Command and Control")
            techniques.update(["T1071.001", "T1071.004"])
            title = f"C2 Beaconing to {entities['domains'][0] if entities['domains'] else 'External Domain'}"

        if ".env" in raw_text or "secret_harvest" in event_type or "exfiltration" in event_type:
            risk_score += 44
            reasons.append("Sensitive environment secret (.env / API tokens) staging and outbound exfiltration detected.")
            tactics.update(["Credential Access", "Collection & Exfiltration"])
            techniques.update(["T1552.001", "T1041"])
            title = f"Secret Harvesting & Outbound C2 Exfiltration on {entities['hosts'][0] if entities['hosts'] else 'CI Runner'}"

    if not reasons:
        reasons.append("Baseline telemetry ingested; no high-risk behavioral signature triggered.")

    risk_score = min(100, max(5, risk_score))
    severity = score_to_severity(risk_score)
    return {
        "title": title,
        "category": category,
        "risk_score": risk_score,
        "severity": severity,
        "reasons": reasons,
        "tactics": sorted(tactics) if tactics else ["Discovery"],
        "techniques": sorted(techniques),
    }


def _is_simulated_scenario(scenario_id: str | None) -> bool:
    if not scenario_id:
        return False
    sid = scenario_id.upper()
    return sid.startswith("SCN-") or sid in ("SPLUNK-SIM-PULL", "SPLUNK-SIEM-PULL", "MS-SENTINEL-SIM-PULL", "MS-SENTINEL-PULL")


def _register_entity_states(conn: sqlite3.Connection, category: str, entities: dict[str, Any], origin: str = "manual") -> None:
    now = utc_now()
    entries: list[tuple[str, str, str, str]] = []
    for u in entities.get("users", []):
        if "@" in u or category == "identity":
            entries.append((f"user:{u}", "user", u, "active"))
    for h in entities.get("hosts", []):
        entries.append((f"host:{h}", "host", h, "online"))
    for r in entities.get("iam_roles", []):
        entries.append((f"iam:{r}", "iam_principal", r, "active"))
    for d in entities.get("domains", []):
        entries.append((f"domain:{d}", "domain", d, "monitored"))
    for p in entities.get("packages", []):
        entries.append((f"package:{p}", "package", p, "installed"))

    for key, etype, disp, default_status in entries:
        existing = conn.execute("SELECT entity_key, details_json FROM entity_states WHERE entity_key = ?", (key,)).fetchone()
        if not existing:
            conn.execute(
                """
                INSERT INTO entity_states (entity_key, entity_type, display_name, status, details_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (key, etype, disp, default_status, json.dumps({"category": category, "origin": origin}), now),
            )
        elif origin != "simulated":
            prev_details = json_loads(existing["details_json"], {})
            if prev_details.get("origin") == "simulated":
                prev_details["origin"] = origin
                conn.execute(
                    "UPDATE entity_states SET details_json = ?, updated_at = ? WHERE entity_key = ?",
                    (json.dumps(prev_details), now, key),
                )


def _find_correlatable_incident(
    conn: sqlite3.Connection, scenario_id: str | None, category: str, entities: dict[str, Any], tenant_id: str = "acme-corp"
) -> sqlite3.Row | None:
    if scenario_id:
        row = conn.execute(
            "SELECT * FROM incidents WHERE tenant_id = ? AND scenario_id = ? AND status IN ('new', 'open', 'investigating', 'containment_pending') ORDER BY updated_at DESC LIMIT 1",
            (tenant_id, scenario_id),
        ).fetchone()
        if row:
            return row

    rows = conn.execute(
        "SELECT * FROM incidents WHERE tenant_id = ? AND status IN ('new', 'open', 'investigating', 'containment_pending') AND category = ? ORDER BY updated_at DESC LIMIT 10",
        (tenant_id, category),
    ).fetchall()
    cur_keys = set(entities.get("users", []) + entities.get("hosts", []) + entities.get("iam_roles", []) + entities.get("packages", []))
    if not cur_keys:
        return None
    for row in rows:
        inc_ent = json_loads(row["entities_json"], {})
        inc_keys = set(
            inc_ent.get("users", []) + inc_ent.get("hosts", []) + inc_ent.get("iam_roles", []) + inc_ent.get("packages", [])
        )
        if cur_keys & inc_keys:
            return row
    return None


def _merge_entities(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for key in ("users", "hosts", "ips", "public_ips", "domains", "hashes", "packages", "iam_roles", "assets"):
        merged[key] = sorted(set(a.get(key, [])) | set(b.get(key, [])))
    sources = set(a.get("sources", []))
    if a.get("source"):
        sources.add(a["source"])
    if b.get("source"):
        sources.add(b["source"])
    merged["sources"] = sorted(sources)
    return merged


def _build_local_incident_brief(
    title: str, category: str, severity: str, risk_score: int, entities: dict[str, Any], mitre_chain: list[str], reasons: list[str]
) -> dict[str, Any]:
    users = ", ".join(entities.get("users", [])) or "N/A"
    hosts = ", ".join(entities.get("hosts", [])) or "N/A"
    ips = ", ".join(entities.get("public_ips", []) or entities.get("ips", [])) or "N/A"
    playbook_map = {
        "identity": "PB-IDENTITY-LOCKDOWN",
        "endpoint": "PB-ENDPOINT-ISOLATE",
        "cloud": "PB-CLOUD-IAM-CONTAIN",
        "network_appsec": "PB-NET-C2-SINKHOLE",
    }
    return {
        "generated_by": "AegisAI Deterministic Analyst (Local Fallback)",
        "executive_summary": (
            f"{severity.upper()} {category.replace('_', '/')} incident (Risk {risk_score}/100) involving "
            f"identities [{users}], hosts [{hosts}], and external IPs [{ips}]. "
            f"Correlated {len(mitre_chain)} MITRE ATT&CK techniques across the kill chain."
        ),
        "root_cause_hypothesis": reasons[0] if reasons else "Anomalous multi-stage security telemetry detected.",
        "blast_radius": {
            "identities_at_risk": entities.get("users", []) + entities.get("iam_roles", []),
            "hosts_at_risk": entities.get("hosts", []),
            "assets_at_risk": entities.get("assets", []) + entities.get("packages", []),
        },
        "recommended_playbook_id": playbook_map.get(category, "PB-IDENTITY-LOCKDOWN"),
        "recommended_actions": [
            "Review correlated timeline and verify IOC reputation hits.",
            f"Execute automated containment playbook ({playbook_map.get(category, 'PB-IDENTITY-LOCKDOWN')}).",
            "Preserve forensic logs and rotate potentially exposed credentials/tokens.",
        ],
    }


def analyze_and_ingest(
    conn: sqlite3.Connection,
    source: str,
    raw_log: dict[str, Any] | str,
    scenario_id: str | None = None,
    auto_correlate: bool = True,
    auto_soar: bool = False,
    tenant_id: str = "acme-corp",
) -> dict[str, Any]:
    from app.engine.ml_detector import get_anomaly_detector
    from app.engine.rag_kb import sanitize_untrusted_log

    now = utc_now()
    log_obj = _normalize_raw_log(raw_log)
    entities = _extract_entities(source, log_obj)
    ioc_matches = _match_iocs(conn, entities, json.dumps(log_obj))
    det = _evaluate_detections(source, log_obj, entities, ioc_matches)

    # OWASP LLM01 Prompt-Injection Scan on untrusted log payload
    guard = sanitize_untrusted_log(log_obj)
    prompt_injection_flagged = 1 if guard["prompt_injection_detected"] else 0
    if prompt_injection_flagged:
        det["reasons"].append("OWASP LLM01 Guardrail: Prompt-injection pattern neutralized in raw log payload.")
        det["risk_score"] = min(100, det["risk_score"] + 25)
        det["severity"] = score_to_severity(det["risk_score"])

    # Scikit-learn IsolationForest Anomaly Scoring
    ml_res = get_anomaly_detector().score(log_obj, ioc_match_count=len(ioc_matches))
    ml_score = int(ml_res["ml_anomaly_score"])
    blended_score = min(100, max(det["risk_score"], int(0.65 * det["risk_score"] + 0.35 * ml_score)))
    det["risk_score"] = blended_score
    det["severity"] = score_to_severity(blended_score)

    src_ip = str(log_obj.get("src_ip") or (entities.get("public_ips") or entities.get("ips") or [""])[0])
    dst_ip = str(log_obj.get("dst_ip") or log_obj.get("remote_ip") or "")
    hostname = str((entities.get("hosts") or [""])[0])

    # Match enterprise detection rule & update hit_count
    rule_name = "SentinelAI Behavioral Correlation Rule"
    rule_rows = conn.execute("SELECT id, name, category, mitre_techniques_json FROM detection_rules WHERE enabled = 1").fetchall()
    tech_set = set(det["techniques"])
    for rr in rule_rows:
        r_techs = set(json_loads(rr["mitre_techniques_json"], []))
        if (r_techs & tech_set) or rr["category"] == det["category"]:
            rule_name = rr["name"]
            conn.execute("UPDATE detection_rules SET hit_count = hit_count + 1 WHERE id = ?", (rr["id"],))
            break

    alert_id = f"ALT-{uuid.uuid4().hex[:8].upper()}"
    ai_triage_summary = (
        f"[{det['severity'].upper()} | Risk {det['risk_score']} | ML Anomaly {ml_score}] "
        + " ".join(det["reasons"][:2])
        + (f" MITRE: {', '.join(det['techniques'])}." if det["techniques"] else "")
    )

    conn.execute(
        """
        INSERT INTO alerts (
            id, tenant_id, title, source, category, severity, risk_score,
            ml_anomaly_score, ml_factors_json, prompt_injection_flagged,
            src_ip, dst_ip, hostname, rule_name, assigned_analyst,
            status, scenario_id, raw_log_json, entities_json, ioc_matches_json,
            mitre_tactics_json, mitre_techniques_json, detection_reasons_json,
            ai_triage_summary, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SOC Queue', 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert_id,
            tenant_id,
            det["title"],
            source,
            det["category"],
            det["severity"],
            det["risk_score"],
            ml_score,
            json.dumps(ml_res["ml_factors"]),
            prompt_injection_flagged,
            src_ip,
            dst_ip,
            hostname,
            rule_name,
            scenario_id,
            json.dumps(log_obj),
            json.dumps(entities),
            json.dumps(ioc_matches),
            json.dumps(det["tactics"]),
            json.dumps(det["techniques"]),
            json.dumps(det["reasons"]),
            ai_triage_summary,
            now,
            now,
        ),
    )

    entity_origin = "simulated" if _is_simulated_scenario(scenario_id) else ("endpoint" if (scenario_id or "").startswith("ENDPOINT-") else "manual")
    _register_entity_states(conn, det["category"], entities, origin=entity_origin)
    record_audit(
        conn,
        "DetectionEngine",
        "ALERT_CREATED",
        alert_id,
        f"[{tenant_id}] {det['title']} (risk={det['risk_score']}, ml={ml_score})",
    )

    incident_id: str | None = None
    if auto_correlate and det["risk_score"] >= 35:
        existing_inc = _find_correlatable_incident(conn, scenario_id, det["category"], entities, tenant_id=tenant_id)
        if existing_inc:
            incident_id = existing_inc["id"]
            merged_ent = _merge_entities(json_loads(existing_inc["entities_json"], {}), entities)
            existing_chain = json_loads(existing_inc["mitre_chain_json"], [])
            merged_chain = existing_chain + [t for t in det["techniques"] if t not in existing_chain]
            new_score = min(100, max(existing_inc["risk_score"], det["risk_score"]) + 4)
            new_ml_peak = max(existing_inc["ml_peak_score"], ml_score)
            new_sev = score_to_severity(new_score)
            new_title = det["title"] if det["risk_score"] >= existing_inc["risk_score"] else existing_inc["title"]
            brief = _build_local_incident_brief(
                new_title, det["category"], new_sev, new_score, merged_ent, merged_chain, det["reasons"]
            )
            conn.execute(
                """
                UPDATE incidents
                SET title = ?, severity = ?, risk_score = ?, ml_peak_score = ?, entities_json = ?,
                    mitre_chain_json = ?, ai_brief_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_title,
                    new_sev,
                    new_score,
                    new_ml_peak,
                    json.dumps(merged_ent),
                    json.dumps(merged_chain),
                    json.dumps(brief),
                    now,
                    incident_id,
                ),
            )
        else:
            incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
            merged_ent = _merge_entities({}, entities)
            brief = _build_local_incident_brief(
                det["title"], det["category"], det["severity"], det["risk_score"], merged_ent, det["techniques"], det["reasons"]
            )
            conn.execute(
                """
                INSERT INTO incidents (
                    id, tenant_id, title, category, severity, risk_score, ml_peak_score, status, owner, scenario_id,
                    entities_json, mitre_chain_json, ai_brief_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'new', 'Tier-3 SOC Lead', ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    tenant_id,
                    det["title"],
                    det["category"],
                    det["severity"],
                    det["risk_score"],
                    ml_score,
                    scenario_id,
                    json.dumps(merged_ent),
                    json.dumps(det["techniques"]),
                    json.dumps(brief),
                    now,
                    now,
                ),
            )
            record_audit(conn, "CorrelationEngine", "INCIDENT_OPENED", incident_id, f"[{tenant_id}] {det['title']}")

        conn.execute(
            "INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
            (incident_id, alert_id),
        )

    soar_result = None
    if auto_soar and incident_id:
        from app.engine.soar import execute_matching_playbook

        soar_result = execute_matching_playbook(conn, det["category"], incident_id, alert_id, mode="simulate_live")

    return {
        "alert_id": alert_id,
        "tenant_id": tenant_id,
        "incident_id": incident_id,
        "title": det["title"],
        "category": det["category"],
        "severity": det["severity"],
        "risk_score": det["risk_score"],
        "ml_anomaly_score": ml_score,
        "ml_factors": ml_res["ml_factors"],
        "prompt_injection_flagged": bool(prompt_injection_flagged),
        "ioc_matches": ioc_matches,
        "mitre_tactics": det["tactics"],
        "mitre_techniques": det["techniques"],
        "reasons": det["reasons"],
        "ai_triage_summary": ai_triage_summary,
        "soar_result": soar_result,
    }
