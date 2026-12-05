from __future__ import annotations

import json
import os
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from app.db import get_conn, init_db, json_loads, record_audit, utc_now
from app.engine import ai_engine, detector, scenarios, sentinel_connector, soar, splunk_connector, threat_intel
from app.models import (
    AgentActionRequest,
    AIChatRequest,
    AIInvestigateRequest,
    AlertStatusUpdate,
    DetectionRuleToggleRequest,
    EndpointTelemetryBatch,
    IOCCreateRequest,
    IOCEnrichRequest,
    IncidentStatusUpdate,
    LLMConfigUpdate,
    LogIngestRequest,
    PlaybookApproveRequest,
    PlaybookRunRequest,
    PlaybookToggleRequest,
    ScenarioRunRequest,
    SentinelConfigUpdate,
    SentinelPullRequest,
    SplunkConfigUpdate,
    SplunkPullRequest,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _purge_simulated_data(conn: sqlite3.Connection) -> dict[str, int]:
    sim_filter = (
        "scenario_id LIKE 'SCN-%' OR scenario_id IN "
        "('SPLUNK-SIEM-PULL', 'SPLUNK-SIM-PULL', 'MS-SENTINEL-PULL', 'MS-SENTINEL-SIM-PULL')"
    )
    alerts_del = conn.execute(f"DELETE FROM alerts WHERE {sim_filter}").rowcount
    inc_del = conn.execute(f"DELETE FROM incidents WHERE {sim_filter}").rowcount
    conn.execute("DELETE FROM incident_alerts WHERE incident_id NOT IN (SELECT id FROM incidents) OR alert_id NOT IN (SELECT id FROM alerts)")
    conn.execute("DELETE FROM playbook_runs WHERE incident_id IS NOT NULL AND incident_id NOT IN (SELECT id FROM incidents)")

    agents = conn.execute("SELECT agent_id, hostname, os_type, status, last_seen FROM endpoint_agents").fetchall()
    agent_hosts = {a["hostname"] for a in agents}
    real_alerts = conn.execute("SELECT hostname, src_ip, entities_json FROM alerts").fetchall()
    real_refs: set[str] = set(agent_hosts)
    for ra in real_alerts:
        if ra["hostname"]:
            real_refs.add(ra["hostname"])
        if ra["src_ip"]:
            real_refs.add(ra["src_ip"])
        ents = json_loads(ra["entities_json"], {})
        for bucket in ("users", "hosts", "ips", "public_ips", "domains", "packages", "iam_roles", "assets"):
            for v in ents.get(bucket, []):
                real_refs.add(str(v))

    ent_rows = conn.execute("SELECT entity_key, display_name, details_json FROM entity_states").fetchall()
    ent_del = 0
    for er in ent_rows:
        details = json_loads(er["details_json"], {})
        is_sim = details.get("origin") == "simulated"
        is_real_agent_host = er["entity_key"].startswith("host:") and er["display_name"] in agent_hosts
        if not is_real_agent_host and (is_sim or er["display_name"] not in real_refs):
            conn.execute("DELETE FROM entity_states WHERE entity_key = ?", (er["entity_key"],))
            ent_del += 1

    now = utc_now()
    for ag in agents:
        host_key = f"host:{ag['hostname']}"
        conn.execute(
            """
            INSERT INTO entity_states (entity_key, entity_type, display_name, status, details_json, updated_at)
            VALUES (?, 'host', ?, ?, ?, ?)
            ON CONFLICT(entity_key) DO UPDATE SET
                status = excluded.status,
                details_json = excluded.details_json,
                updated_at = excluded.updated_at
            """,
            (host_key, ag["hostname"], ag["status"], json.dumps({"category": "endpoint", "origin": "endpoint", "agent_id": ag["agent_id"]}), ag["last_seen"] or now),
        )
    return {"alerts_removed": alerts_del, "incidents_removed": inc_del, "entities_removed": ent_del, "manual_agents_kept": len(agents)}


def bootstrap_platform() -> None:
    init_db()
    with get_conn() as conn:
        threat_intel.seed_threat_intel(conn)
        soar.seed_playbooks(conn)
        if os.environ.get("AEGIS_SEED_DEMO") == "1":
            scenarios.seed_initial_demo_scenario(conn)
        else:
            _purge_simulated_data(conn)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap_platform()
    yield


app = FastAPI(
    title="SentinelAI — AI-Powered Security Operations & Splunk Intelligence Platform",
    version="2.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_ui() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/mobile", include_in_schema=False)
@app.get("/mobile-agent", include_in_schema=False)
def serve_mobile_agent() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "mobile.html"))


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "SentinelAI SOC"}


@app.get("/api/dashboard")
def get_dashboard(tenant_id: Annotated[str, Query()] = "") -> dict[str, Any]:
    with get_conn() as conn:
        if tenant_id:
            alerts = conn.execute(
                "SELECT * FROM alerts WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,)
            ).fetchall()
            incidents = conn.execute(
                "SELECT * FROM incidents WHERE tenant_id = ? ORDER BY risk_score DESC, updated_at DESC", (tenant_id,)
            ).fetchall()
        else:
            alerts = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC").fetchall()
            incidents = conn.execute("SELECT * FROM incidents ORDER BY risk_score DESC, updated_at DESC").fetchall()
        entities = conn.execute("SELECT * FROM entity_states ORDER BY updated_at DESC LIMIT 30").fetchall()
        runs = conn.execute("SELECT * FROM playbook_runs ORDER BY executed_at DESC LIMIT 10").fetchall()
        audits = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 20").fetchall()
        total_ioc_hits = conn.execute("SELECT COALESCE(SUM(hit_count), 0) AS total FROM iocs").fetchone()["total"]

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        cat_counts: dict[str, int] = {}
        risk_sum = 0
        ml_sum = 0
        ml_anomalies = 0
        for a in alerts:
            sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1
            cat_counts[a["category"]] = cat_counts.get(a["category"], 0) + 1
            risk_sum += a["risk_score"]
            ml_sum += a["ml_anomaly_score"]
            if a["ml_anomaly_score"] >= 60:
                ml_anomalies += 1

        open_incidents = sum(1 for i in incidents if i["status"] in ("new", "open", "investigating", "containment_pending"))
        contained_incidents = sum(1 for i in incidents if i["status"] in ("contained", "resolved", "closed"))
        contained_entities = sum(
            1 for e in entities if e["status"] in ("locked", "isolated", "quarantined", "sinkholed", "blocked")
        )
        ioc_total = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()["c"]
        playbooks_enabled = conn.execute("SELECT COUNT(*) AS c FROM playbooks WHERE enabled = 1").fetchone()["c"]
        rules_enabled = conn.execute("SELECT COUNT(*) AS c FROM detection_rules WHERE enabled = 1").fetchone()["c"]
        endpoint_agents_count = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents").fetchone()["c"]
        containment_rate = round((contained_incidents / len(incidents)) * 100) if incidents else 100
        mttr_minutes = 14 if contained_incidents else 28
        timeline_series = [
            {
                "id": a["id"],
                "label": a["source"],
                "risk_score": a["risk_score"],
                "ml_anomaly_score": a["ml_anomaly_score"],
                "severity": a["severity"],
                "title": a["title"],
                "created_at": a["created_at"],
            }
            for a in reversed(alerts[:24])
        ]

        return {
            "tenant_id": tenant_id or "all",
            "kpis": {
                "total_alerts": len(alerts),
                "total_incidents": len(incidents),
                "open_incidents": open_incidents,
                "contained_incidents": contained_incidents,
                "containment_rate": containment_rate,
                "critical_alerts": sev_counts["critical"],
                "critical_incidents": sum(1 for i in incidents if i["severity"] == "critical"),
                "high_incidents": sum(1 for i in incidents if i["severity"] == "high"),
                "high_alerts": sev_counts["high"],
                "ioc_hits": total_ioc_hits,
                "ioc_total": ioc_total,
                "playbooks_enabled": playbooks_enabled,
                "rules_enabled": rules_enabled,
                "endpoint_agents_count": endpoint_agents_count,
                "contained_entities": contained_entities,
                "avg_risk_score": round(risk_sum / len(alerts)) if alerts else 0,
                "avg_ml_score": round(ml_sum / len(alerts)) if alerts else 0,
                "ml_anomalies": ml_anomalies,
                "mttr_minutes": mttr_minutes,
                "mttd_minutes": 3,
            },
            "severity_breakdown": sev_counts,
            "category_breakdown": cat_counts,
            "timeline_series": timeline_series,
            "recent_alerts": [
                {
                    "id": a["id"],
                    "tenant_id": a["tenant_id"],
                    "title": a["title"],
                    "source": a["source"],
                    "category": a["category"],
                    "severity": a["severity"],
                    "risk_score": a["risk_score"],
                    "ml_anomaly_score": a["ml_anomaly_score"],
                    "prompt_injection_flagged": bool(a["prompt_injection_flagged"]),
                    "src_ip": a["src_ip"],
                    "dst_ip": a["dst_ip"],
                    "hostname": a["hostname"],
                    "rule_name": a["rule_name"],
                    "assigned_analyst": a["assigned_analyst"],
                    "status": a["status"],
                    "mitre_techniques": json_loads(a["mitre_techniques_json"], []),
                    "created_at": a["created_at"],
                }
                for a in alerts[:20]
            ],
            "incidents": [
                {
                    "id": i["id"],
                    "tenant_id": i["tenant_id"],
                    "title": i["title"],
                    "category": i["category"],
                    "severity": i["severity"],
                    "risk_score": i["risk_score"],
                    "ml_peak_score": i["ml_peak_score"],
                    "status": i["status"],
                    "owner": i["owner"],
                    "scenario_id": i["scenario_id"],
                    "mitre_chain": json_loads(i["mitre_chain_json"], []),
                    "created_at": i["created_at"],
                    "updated_at": i["updated_at"],
                }
                for i in incidents
            ],
            "entity_states": [
                {
                    "entity_key": e["entity_key"],
                    "entity_type": e["entity_type"],
                    "display_name": e["display_name"],
                    "status": e["status"],
                    "updated_at": e["updated_at"],
                }
                for e in entities
            ],
            "recent_runs": [
                {
                    "id": r["id"],
                    "playbook_id": r["playbook_id"],
                    "playbook_name": r["playbook_name"],
                    "incident_id": r["incident_id"],
                    "mode": r["mode"],
                    "status": r["status"],
                    "approval_status": r["approval_status"],
                    "approved_by": r["approved_by"],
                    "executed_at": r["executed_at"],
                }
                for r in runs
            ],
            "audit_logs": [dict(x) for x in audits],
            "llm": ai_engine.get_llm_config(conn),
            "splunk": splunk_connector.get_splunk_config(conn),
        }


@app.get("/api/metrics")
def get_metrics(tenant_id: Annotated[str, Query()] = "") -> dict[str, Any]:
    return get_dashboard(tenant_id=tenant_id)["kpis"]


@app.post("/api/ingest")
@app.post("/api/events")
def ingest_log(req: LogIngestRequest) -> dict[str, Any]:
    with get_conn() as conn:
        return detector.analyze_and_ingest(
            conn=conn,
            source=req.source,
            raw_log=req.raw_log,
            scenario_id=req.scenario_id,
            auto_correlate=req.auto_correlate,
            auto_soar=req.auto_soar,
            tenant_id=req.tenant_id,
        )


@app.get("/api/alerts")
def get_alerts(
    severity: Annotated[str, Query()] = "",
    status: Annotated[str, Query()] = "",
    category: Annotated[str, Query()] = "",
    source: Annotated[str, Query()] = "",
    search: Annotated[str, Query()] = "",
    tenant_id: Annotated[str, Query()] = "",
    sort_by: Annotated[str, Query()] = "created_at",
    sort_dir: Annotated[str, Query()] = "desc",
) -> list[dict[str, Any]]:
    with get_conn() as conn:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if tenant_id:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        if severity:
            sql += " AND severity = ?"
            params.append(severity)
        if status:
            sql += " AND status = ?"
            params.append(status)
        if category:
            sql += " AND category = ?"
            params.append(category)
        if source:
            sql += " AND LOWER(source) LIKE ?"
            params.append(f"%{source.lower()}%")
        if search:
            like = f"%{search.lower()}%"
            sql += " AND (LOWER(id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(src_ip) LIKE ? OR LOWER(hostname) LIKE ? OR LOWER(rule_name) LIKE ?)"
            params.extend([like, like, like, like, like])
        allowed_sort = {"created_at", "risk_score", "severity", "ml_anomaly_score", "source", "status"}
        col = sort_by if sort_by in allowed_sort else "created_at"
        direction = "ASC" if sort_dir.lower() == "asc" else "DESC"
        sql += f" ORDER BY {col} {direction} LIMIT 200"
        rows = conn.execute(sql, params).fetchall()
        return [
            {
                "id": r["id"],
                "tenant_id": r["tenant_id"],
                "title": r["title"],
                "source": r["source"],
                "category": r["category"],
                "severity": r["severity"],
                "risk_score": r["risk_score"],
                "ml_anomaly_score": r["ml_anomaly_score"],
                "ml_factors": json_loads(r["ml_factors_json"], []),
                "prompt_injection_flagged": bool(r["prompt_injection_flagged"]),
                "src_ip": r["src_ip"],
                "dst_ip": r["dst_ip"],
                "hostname": r["hostname"],
                "rule_name": r["rule_name"],
                "assigned_analyst": r["assigned_analyst"],
                "status": r["status"],
                "scenario_id": r["scenario_id"],
                "entities": json_loads(r["entities_json"], {}),
                "ioc_matches": json_loads(r["ioc_matches_json"], []),
                "mitre_tactics": json_loads(r["mitre_tactics_json"], []),
                "mitre_techniques": json_loads(r["mitre_techniques_json"], []),
                "reasons": json_loads(r["detection_reasons_json"], []),
                "ai_triage_summary": r["ai_triage_summary"],
                "raw_log": json_loads(r["raw_log_json"], {}),
                "created_at": r["created_at"],
            }
            for r in rows
        ]


@app.patch("/api/alerts/{alert_id}")
def update_alert_status(alert_id: str, req: AlertStatusUpdate) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        now = utc_now()
        new_status = req.status or row["status"]
        new_analyst = req.assigned_analyst or row["assigned_analyst"]
        conn.execute(
            "UPDATE alerts SET status = ?, assigned_analyst = ?, updated_at = ? WHERE id = ?",
            (new_status, new_analyst, now, alert_id),
        )
        record_audit(
            conn,
            "SOC Analyst",
            "ALERT_UPDATED",
            alert_id,
            f"status={new_status}, analyst={new_analyst}" + (f" note={req.analyst_note}" if req.analyst_note else ""),
        )
        return {"id": alert_id, "status": new_status, "assigned_analyst": new_analyst, "updated_at": now}


@app.get("/api/incidents")
def get_incidents(status: Annotated[str, Query()] = "", tenant_id: Annotated[str, Query()] = "") -> list[dict[str, Any]]:
    with get_conn() as conn:
        sql = """
            SELECT i.*, COUNT(ia.alert_id) AS alert_count
            FROM incidents i
            LEFT JOIN incident_alerts ia ON ia.incident_id = i.id
            WHERE 1=1
        """
        params: list[Any] = []
        if tenant_id:
            sql += " AND i.tenant_id = ?"
            params.append(tenant_id)
        if status:
            sql += " AND i.status = ?"
            params.append(status)
        sql += " GROUP BY i.id ORDER BY i.risk_score DESC, i.updated_at DESC"
        rows = conn.execute(sql, params).fetchall()
        return [
            {
                "id": r["id"],
                "tenant_id": r["tenant_id"],
                "title": r["title"],
                "category": r["category"],
                "severity": r["severity"],
                "risk_score": r["risk_score"],
                "ml_peak_score": r["ml_peak_score"],
                "status": r["status"],
                "owner": r["owner"],
                "analyst_notes": json_loads(r["analyst_notes_json"], []),
                "scenario_id": r["scenario_id"],
                "alert_count": r["alert_count"],
                "entities": json_loads(r["entities_json"], {}),
                "mitre_chain": json_loads(r["mitre_chain_json"], []),
                "ai_brief": json_loads(r["ai_brief_json"], {}),
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]


@app.get("/api/incidents/{incident_id}")
def get_incident_detail(incident_id: str) -> dict[str, Any]:
    with get_conn() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        alerts = conn.execute(
            """
            SELECT a.* FROM alerts a
            JOIN incident_alerts ia ON ia.alert_id = a.id
            WHERE ia.incident_id = ?
            ORDER BY a.created_at ASC
            """,
            (incident_id,),
        ).fetchall()
        runs = conn.execute(
            "SELECT * FROM playbook_runs WHERE incident_id = ? ORDER BY executed_at DESC",
            (incident_id,),
        ).fetchall()
        playbooks = soar.list_playbooks(conn)
        return {
            "incident": {
                "id": inc["id"],
                "tenant_id": inc["tenant_id"],
                "title": inc["title"],
                "category": inc["category"],
                "severity": inc["severity"],
                "risk_score": inc["risk_score"],
                "ml_peak_score": inc["ml_peak_score"],
                "status": inc["status"],
                "scenario_id": inc["scenario_id"],
                "entities": json_loads(inc["entities_json"], {}),
                "mitre_chain": json_loads(inc["mitre_chain_json"], []),
                "ai_brief": json_loads(inc["ai_brief_json"], {}),
                "created_at": inc["created_at"],
                "updated_at": inc["updated_at"],
            },
            "alerts": [
                {
                    "id": a["id"],
                    "tenant_id": a["tenant_id"],
                    "title": a["title"],
                    "source": a["source"],
                    "category": a["category"],
                    "severity": a["severity"],
                    "risk_score": a["risk_score"],
                    "ml_anomaly_score": a["ml_anomaly_score"],
                    "ml_factors": json_loads(a["ml_factors_json"], []),
                    "prompt_injection_flagged": bool(a["prompt_injection_flagged"]),
                    "status": a["status"],
                    "entities": json_loads(a["entities_json"], {}),
                    "ioc_matches": json_loads(a["ioc_matches_json"], []),
                    "mitre_tactics": json_loads(a["mitre_tactics_json"], []),
                    "mitre_techniques": json_loads(a["mitre_techniques_json"], []),
                    "reasons": json_loads(a["detection_reasons_json"], []),
                    "ai_triage_summary": a["ai_triage_summary"],
                    "raw_log": json_loads(a["raw_log_json"], {}),
                    "created_at": a["created_at"],
                }
                for a in alerts
            ],
            "playbook_runs": [
                {
                    "id": r["id"],
                    "playbook_id": r["playbook_id"],
                    "playbook_name": r["playbook_name"],
                    "mode": r["mode"],
                    "status": r["status"],
                    "approval_status": r["approval_status"],
                    "approved_by": r["approved_by"],
                    "steps_log": json_loads(r["steps_log_json"], []),
                    "executed_at": r["executed_at"],
                }
                for r in runs
            ],
            "recommended_playbooks": [p for p in playbooks if p["trigger_category"] == inc["category"]] or playbooks,
        }


def _build_incident_graph(conn: Any, inc: Any) -> dict[str, Any]:
    entities = json_loads(inc["entities_json"], {})
    state_rows = conn.execute("SELECT entity_key, status FROM entity_states").fetchall()
    state_map = {r["entity_key"]: r["status"] for r in state_rows}

    nodes: list[dict[str, Any]] = [
        {
            "id": inc["id"],
            "label": inc["id"],
            "sublabel": inc["severity"].upper(),
            "kind": "incident",
            "status": inc["status"],
        }
    ]
    edges: list[dict[str, str]] = []

    def add_group(items: list[str], kind: str, prefix: str, relation: str) -> None:
        for val in items[:4]:
            nid = f"{prefix}:{val}"
            nodes.append(
                {
                    "id": nid,
                    "label": val,
                    "sublabel": kind.upper(),
                    "kind": kind,
                    "status": state_map.get(nid, "monitored"),
                }
            )
            edges.append({"source": nid, "target": inc["id"], "label": relation})

    add_group(entities.get("public_ips", []) or entities.get("ips", []), "ip", "ip", "originates")
    add_group(entities.get("users", []), "user", "user", "impacts")
    add_group(entities.get("iam_roles", []), "iam", "iam", "escalates")
    add_group(entities.get("hosts", []), "host", "host", "compromises")
    add_group(entities.get("domains", []), "domain", "domain", "beacons")
    add_group(entities.get("packages", []), "package", "package", "injects")
    add_group(entities.get("assets", []), "asset", "asset", "targets")

    return {"incident_id": inc["id"], "nodes": nodes, "edges": edges}


@app.get("/api/incidents/{incident_id}/graph")
def get_incident_graph(incident_id: str) -> dict[str, Any]:
    with get_conn() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        return _build_incident_graph(conn, inc)


@app.get("/api/incidents/{incident_id}/export")
def export_incident_report(incident_id: str) -> dict[str, Any]:
    detail = get_incident_detail(incident_id)
    with get_conn() as conn:
        record_audit(conn, "SOC Analyst", "REPORT_EXPORTED", incident_id, "Exported executive incident forensics report")
    return {
        "report_version": "2.0",
        "generated_at": utc_now(),
        "platform": "SentinelAI SOC & Splunk Threat Intelligence",
        **detail,
    }


@app.patch("/api/incidents/{incident_id}")
def update_incident_status(incident_id: str, req: IncidentStatusUpdate) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        now = utc_now()
        new_status = req.status or row["status"]
        new_owner = req.owner or row["owner"]
        notes = json_loads(row["analyst_notes_json"], [])
        if req.analyst_note:
            notes.append({"author": new_owner, "note": req.analyst_note, "timestamp": now})
        conn.execute(
            "UPDATE incidents SET status = ?, owner = ?, analyst_notes_json = ?, updated_at = ? WHERE id = ?",
            (new_status, new_owner, json.dumps(notes), now, incident_id),
        )
        record_audit(
            conn,
            new_owner,
            "INCIDENT_UPDATED",
            incident_id,
            f"status={new_status}, owner={new_owner}" + (f" note={req.analyst_note}" if req.analyst_note else ""),
        )
        return {"id": incident_id, "status": new_status, "owner": new_owner, "analyst_notes": notes, "updated_at": now}


@app.post("/api/ai/investigate")
def ai_investigate(req: AIInvestigateRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            brief = ai_engine.investigate_incident(conn, req.incident_id, action=req.action)
            return {"incident_id": req.incident_id, "ai_brief": brief}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/investigations")
def list_investigations(tenant_id: Annotated[str, Query()] = "") -> list[dict[str, Any]]:
    incs = get_incidents(tenant_id=tenant_id)
    return [
        {
            "incident_id": i["id"],
            "title": i["title"],
            "severity": i["severity"],
            "risk_score": i["risk_score"],
            "status": i["status"],
            "confidence_score": i["ai_brief"].get("confidence_score", 75),
            "generated_by": i["ai_brief"].get("generated_by", "SentinelAI Analyst"),
            "executive_summary": i["ai_brief"].get("executive_summary", ""),
            "updated_at": i["updated_at"],
        }
        for i in incs
    ]


@app.post("/api/investigate/{incident_id}")
def start_investigation_alias(incident_id: str, req: AIInvestigateRequest | None = None) -> dict[str, Any]:
    action = req.action if req else "investigate"
    return ai_investigate(AIInvestigateRequest(incident_id=incident_id, action=action))


@app.get("/api/investigate/{incident_id}")
def get_investigation_alias(incident_id: str) -> dict[str, Any]:
    detail = get_incident_detail(incident_id)
    return {"incident_id": incident_id, "ai_brief": detail["incident"]["ai_brief"], "alerts": detail["alerts"]}


@app.post("/api/ai/chat")
def ai_chat(req: AIChatRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            return ai_engine.ask_copilot(conn, req.incident_id, req.question)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/iocs")
@app.get("/api/threat-intelligence")
def get_iocs(search: Annotated[str, Query()] = "", ioc_type: Annotated[str, Query()] = "") -> list[dict[str, Any]]:
    with get_conn() as conn:
        return threat_intel.list_iocs(conn, search=search, ioc_type=ioc_type)


@app.post("/api/iocs")
def upsert_ioc(req: IOCCreateRequest) -> dict[str, Any]:
    with get_conn() as conn:
        return threat_intel.add_ioc(conn, req.model_dump())


@app.post("/api/iocs/enrich")
def enrich_ioc(req: IOCEnrichRequest) -> dict[str, Any]:
    with get_conn() as conn:
        return threat_intel.enrich_indicators(conn, req.query)


@app.get("/api/mitre")
@app.get("/api/mitre/techniques")
def mitre_heatmap() -> list[dict[str, Any]]:
    with get_conn() as conn:
        return threat_intel.get_mitre_heatmap(conn)


@app.get("/api/detection-rules")
def list_detection_rules() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM detection_rules ORDER BY id").fetchall()
        return [
            {
                "id": r["id"],
                "name": r["name"],
                "category": r["category"],
                "severity": r["severity"],
                "spl_query": r["spl_query"],
                "mitre_techniques": json_loads(r["mitre_techniques_json"], []),
                "description": r["description"],
                "enabled": bool(r["enabled"]),
                "hit_count": r["hit_count"],
            }
            for r in rows
        ]


@app.patch("/api/detection-rules/{rule_id}")
def toggle_detection_rule(rule_id: str, req: DetectionRuleToggleRequest) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM detection_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Detection rule not found")
        conn.execute("UPDATE detection_rules SET enabled = ? WHERE id = ?", (int(req.enabled), rule_id))
        record_audit(conn, "SOC Admin", "RULE_TOGGLED", rule_id, f"enabled={req.enabled}")
        return {"id": rule_id, "enabled": req.enabled}


@app.get("/api/assets")
def list_assets(include_simulated: Annotated[bool, Query()] = False) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM entity_states ORDER BY updated_at DESC").fetchall()
        alerts = conn.execute("SELECT hostname, src_ip, entities_json, risk_score FROM alerts").fetchall()
        assets_out = []
        for r in rows:
            details = json_loads(r["details_json"], {})
            if not include_simulated and details.get("origin") == "simulated":
                continue
            dname = r["display_name"]
            rel_scores = [
                a["risk_score"]
                for a in alerts
                if dname == a["hostname"] or dname == a["src_ip"] or dname in a["entities_json"]
            ]
            assets_out.append(
                {
                    "entity_key": r["entity_key"],
                    "entity_type": r["entity_type"],
                    "display_name": dname,
                    "status": r["status"],
                    "alert_count": len(rel_scores),
                    "peak_risk": max(rel_scores) if rel_scores else 0,
                    "details": details,
                    "updated_at": r["updated_at"],
                }
            )
        return assets_out


@app.get("/api/integrations/status")
def get_integrations_status() -> list[dict[str, Any]]:
    with get_conn() as conn:
        sp = splunk_connector.get_splunk_config(conn)
        ms = sentinel_connector.get_sentinel_config(conn)
        llm = ai_engine.get_llm_config(conn)
        ioc_cnt = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()["c"]
        rule_cnt = conn.execute("SELECT COUNT(*) AS c FROM detection_rules WHERE enabled = 1").fetchone()["c"]
        agent_cnt = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents").fetchone()["c"]
        mobile_cnt = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents WHERE os_type IN ('Android', 'iOS')").fetchone()["c"]
        win_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE LOWER(source) LIKE '%win%' OR LOWER(source) LIKE '%crowdstrike%' OR LOWER(source) LIKE '%sysmon%' OR LOWER(source) LIKE '%endpoint%'").fetchone()["c"]
        lin_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE LOWER(source) LIKE '%linux%' OR LOWER(source) LIKE '%zeek%' OR LOWER(source) LIKE '%cicd%'").fetchone()["c"]
        mob_ev_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE LOWER(source) LIKE '%mobile%'").fetchone()["c"]
        now = utc_now()
        return [
            {
                "id": "splunk-enterprise",
                "name": "Splunk Enterprise",
                "category": "SIEM",
                "status": "connected" if (sp["mode"] == "live" and sp["has_token"]) else "simulated_lab",
                "configured": bool(sp["base_url"]),
                "details": f"Endpoint: {sp['base_url']} · Index: {sp['default_index']} · Webhook: /api/collectors/splunk",
                "last_sync": sp.get("updated_at") or now,
            },
            {
                "id": "splunk-cloud",
                "name": "Splunk Cloud",
                "category": "SIEM",
                "status": "connected" if (sp["mode"] == "live" and sp["has_token"]) else "standby",
                "configured": sp["mode"] == "live",
                "details": "REST API /services/search/jobs & HEC /api/collectors/splunk ready",
                "last_sync": now,
            },
            {
                "id": "microsoft-sentinel",
                "name": "Microsoft Sentinel (Azure Log Analytics)",
                "category": "SIEM",
                "status": "connected" if (ms["mode"] == "live" and ms["has_secret"]) else "simulated_lab",
                "configured": bool(ms["workspace_id"] and ms["has_secret"]),
                "details": f"Workspace: {ms['workspace_id'] or 'Not set (Lab mode)'} · Webhook: /api/collectors/sentinel",
                "last_sync": ms.get("updated_at") or now,
            },
            {
                "id": "windows-endpoints",
                "name": "Windows Endpoints (EventLog / Sysmon / Agent)",
                "category": "Endpoint Collector",
                "status": "active",
                "configured": True,
                "details": f"{agent_cnt} live agent(s) · {win_cnt} Windows/endpoint events · POST /api/collectors/endpoint",
                "last_sync": now,
            },
            {
                "id": "linux-endpoints",
                "name": "Linux Endpoints (Auth / Auditd / Agent)",
                "category": "Endpoint Collector",
                "status": "active",
                "configured": True,
                "details": f"{lin_cnt} Linux/network events · Python collector ready",
                "last_sync": now,
            },
            {
                "id": "mobile-endpoints",
                "name": "Phone / Mobile Endpoints (Android & iOS)",
                "category": "Endpoint Collector",
                "status": "active",
                "configured": True,
                "details": f"{mobile_cnt} mobile agent(s) · {mob_ev_cnt} mobile events · Web Agent /mobile & Termux collector",
                "last_sync": now,
            },
            {
                "id": "mitre-attack",
                "name": "MITRE ATT&CK Enterprise Matrix",
                "category": "Knowledge Base",
                "status": "active",
                "configured": True,
                "details": f"STIX catalog mapped across {rule_cnt} active detection rules",
                "last_sync": now,
            },
            {
                "id": "threat-feeds",
                "name": "Threat Intelligence Feeds",
                "category": "Threat Intel",
                "status": "active",
                "configured": True,
                "details": f"{ioc_cnt} active IOCs (TorExit, OTX, Feodo, OpenSSF)",
                "last_sync": now,
            },
            {
                "id": "openai-gemini-api",
                "name": "OpenAI / Gemini Cloud LLM API",
                "category": "AI Engine",
                "status": "connected" if (llm["provider"] in ("openai", "gemini") and llm["has_api_key"]) else "standby_fallback",
                "configured": llm["has_api_key"],
                "details": f"Active provider: {llm['provider']} ({llm['model']})",
                "last_sync": llm.get("updated_at") or now,
            },
            {
                "id": "ollama-local",
                "name": "Ollama Local LLM",
                "category": "AI Engine",
                "status": "connected" if llm["provider"] == "ollama" else "standby_fallback",
                "configured": llm["provider"] == "ollama",
                "details": f"Endpoint: {llm['endpoint_url'] or 'http://localhost:11434/api/chat'} · Model: {llm['model']}",
                "last_sync": llm.get("updated_at") or now,
            },
        ]


@app.get("/api/reports")
def get_reports(tenant_id: Annotated[str, Query()] = "") -> dict[str, Any]:
    dash = get_dashboard(tenant_id=tenant_id)
    k = dash["kpis"]
    return {
        "generated_at": utc_now(),
        "tenant_id": tenant_id or "all",
        "metrics": {
            "mttd_minutes": k["mttd_minutes"],
            "mttr_minutes": k["mttr_minutes"],
            "containment_rate": k["containment_rate"],
            "total_alerts": k["total_alerts"],
            "total_incidents": k["total_incidents"],
            "ml_anomalies": k["ml_anomalies"],
        },
        "report_catalog": [
            {"id": "RPT-DAILY-SOC", "title": "Daily SOC Operations Summary", "scope": "24h Telemetry & Alert Triage", "records": k["total_alerts"]},
            {"id": "RPT-WEEKLY-SEC", "title": "Weekly Executive Security Posture", "scope": "Incidents, MTTR & Containment KPIs", "records": k["total_incidents"]},
            {"id": "RPT-INC-INV", "title": "AI Incident Investigation Dossier", "scope": "Verified Observations & RAG Citations", "records": len(dash["incidents"])},
            {"id": "RPT-THREAT-DET", "title": "Threat Detection & MITRE Coverage", "scope": "Splunk Rules, IOC Hits & ATT&CK Matrix", "records": k["rules_enabled"]},
        ],
        "analyst_performance": [
            {"analyst": "Tier-3 SOC Lead", "incidents_handled": max(1, k["contained_incidents"]), "avg_mttr_min": k["mttr_minutes"], "accuracy_pct": 97},
            {"analyst": "SentinelAI Autonomous Triage", "incidents_handled": k["total_alerts"], "avg_mttr_min": 1, "accuracy_pct": 94},
        ],
    }


@app.get("/api/reports/export")
def export_reports_csv(tenant_id: Annotated[str, Query()] = "") -> Response:
    alerts = get_alerts(tenant_id=tenant_id)
    lines = ["alert_id,timestamp,severity,risk_score,ml_score,source,src_ip,hostname,rule_name,status,title"]
    for a in alerts:
        title_clean = str(a["title"]).replace('"', '""')
        rule_clean = str(a["rule_name"]).replace('"', '""')
        lines.append(
            f'{a["id"]},{a["created_at"]},{a["severity"]},{a["risk_score"]},{a["ml_anomaly_score"]},{a["source"]},{a["src_ip"]},{a["hostname"]},"{rule_clean}",{a["status"]},"{title_clean}"'
        )
    csv_body = "\n".join(lines)
    return Response(
        content=csv_body,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelai-soc-report.csv"},
    )


@app.get("/api/playbooks")
def get_playbooks() -> dict[str, Any]:
    with get_conn() as conn:
        runs = conn.execute("SELECT * FROM playbook_runs ORDER BY executed_at DESC LIMIT 25").fetchall()
        return {
            "playbooks": soar.list_playbooks(conn),
            "runs": [
                {
                    "id": r["id"],
                    "playbook_id": r["playbook_id"],
                    "playbook_name": r["playbook_name"],
                    "incident_id": r["incident_id"],
                    "alert_id": r["alert_id"],
                    "mode": r["mode"],
                    "status": r["status"],
                    "steps_log": json_loads(r["steps_log_json"], []),
                    "executed_at": r["executed_at"],
                }
                for r in runs
            ],
        }


@app.post("/api/playbooks/run")
def run_playbook(req: PlaybookRunRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            return soar.execute_playbook(
                conn=conn,
                playbook_id=req.playbook_id,
                incident_id=req.incident_id,
                alert_id=req.alert_id,
                mode=req.mode,
                target_override=req.target_override,
                approved_by=req.approved_by,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/playbooks/{playbook_id}/approve")
def approve_and_execute_playbook(playbook_id: str, req: PlaybookApproveRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            record_audit(
                conn,
                req.approved_by,
                "HUMAN_PLAYBOOK_APPROVED",
                req.incident_id,
                f"Approved {playbook_id}" + (f" ({req.note})" if req.note else ""),
            )
            return soar.execute_playbook(
                conn=conn,
                playbook_id=playbook_id,
                incident_id=req.incident_id,
                mode="simulate_live",
                approved_by=req.approved_by,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.patch("/api/playbooks/{playbook_id}")
def toggle_playbook(playbook_id: str, req: PlaybookToggleRequest) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Playbook not found")
        enabled = int(req.enabled) if req.enabled is not None else row["enabled"]
        auto_exec = int(req.auto_execute) if req.auto_execute is not None else row["auto_execute"]
        conn.execute(
            "UPDATE playbooks SET enabled = ?, auto_execute = ? WHERE id = ?",
            (enabled, auto_exec, playbook_id),
        )
        record_audit(conn, "SOC Admin", "PLAYBOOK_UPDATED", playbook_id, f"enabled={enabled}, auto_execute={auto_exec}")
        return {"id": playbook_id, "enabled": bool(enabled), "auto_execute": bool(auto_exec)}


@app.get("/api/scenarios")
def get_scenarios() -> list[dict[str, Any]]:
    return scenarios.list_scenarios()


@app.post("/api/scenarios/run")
def run_scenario(req: ScenarioRunRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            return scenarios.replay_scenario(
                conn=conn,
                scenario_id=req.scenario_id,
                stage_index=req.stage_index,
                auto_soar=req.auto_soar,
                tenant_id=req.tenant_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/splunk/config")
def get_splunk_settings() -> dict[str, Any]:
    with get_conn() as conn:
        return splunk_connector.get_splunk_config(conn)


@app.put("/api/splunk/config")
def put_splunk_settings(req: SplunkConfigUpdate) -> dict[str, Any]:
    with get_conn() as conn:
        return splunk_connector.update_splunk_config(
            conn=conn,
            mode=req.mode,
            base_url=req.base_url,
            default_index=req.default_index,
            spl_query=req.spl_query,
            verify_ssl=req.verify_ssl,
            api_token=req.api_token,
        )


@app.post("/api/splunk/pull")
def pull_splunk_alerts(req: SplunkPullRequest) -> dict[str, Any]:
    with get_conn() as conn:
        return splunk_connector.pull_and_ingest_splunk(
            conn=conn,
            spl_query=req.spl_query,
            limit=req.limit,
            tenant_id=req.tenant_id,
        )


@app.post("/api/splunk/test")
def test_splunk_integration() -> dict[str, Any]:
    with get_conn() as conn:
        return splunk_connector.test_splunk_connection(conn)


@app.post("/api/collectors/splunk")
def receive_splunk_webhook(
    payload: dict[str, Any] = Body(...),
    tenant_id: Annotated[str, Query()] = "acme-corp",
) -> dict[str, Any]:
    """Receive real-time Splunk Alert Action webhooks or HEC event JSON."""
    raw_ev = payload.get("result") or payload.get("event") or payload
    src = f"splunk:{payload.get('sourcetype', payload.get('search_name', 'webhook'))}"
    with get_conn() as conn:
        res = detector.analyze_and_ingest(
            conn=conn,
            source=src,
            raw_log=raw_ev,
            scenario_id="SPLUNK-WEBHOOK",
            auto_correlate=True,
            auto_soar=False,
            tenant_id=tenant_id,
        )
        record_audit(conn, "SplunkWebhook", "SPLUNK_WEBHOOK_INGESTED", res["alert_id"], f"source={src}")
        return res


@app.get("/api/sentinel/config")
def get_sentinel_settings() -> dict[str, Any]:
    with get_conn() as conn:
        return sentinel_connector.get_sentinel_config(conn)


@app.put("/api/sentinel/config")
def put_sentinel_settings(req: SentinelConfigUpdate) -> dict[str, Any]:
    with get_conn() as conn:
        return sentinel_connector.update_sentinel_config(
            conn=conn,
            mode=req.mode,
            azure_tenant_id=req.azure_tenant_id,
            client_id=req.client_id,
            workspace_id=req.workspace_id,
            kql_query=req.kql_query,
            client_secret=req.client_secret,
        )


@app.post("/api/sentinel/pull")
def pull_sentinel_alerts(req: SentinelPullRequest) -> dict[str, Any]:
    with get_conn() as conn:
        return sentinel_connector.pull_and_ingest_sentinel(
            conn=conn,
            kql_query=req.kql_query,
            limit=req.limit,
            tenant_id=req.tenant_id,
        )


@app.post("/api/sentinel/test")
def test_sentinel_integration() -> dict[str, Any]:
    with get_conn() as conn:
        return sentinel_connector.test_sentinel_connection(conn)


@app.post("/api/collectors/sentinel")
def receive_sentinel_webhook(
    payload: dict[str, Any] = Body(...),
    tenant_id: Annotated[str, Query()] = "acme-corp",
) -> dict[str, Any]:
    """Receive real-time Microsoft Sentinel Automation Rule / Logic App webhooks."""
    with get_conn() as conn:
        return sentinel_connector.ingest_sentinel_webhook(conn, payload, tenant_id=tenant_id)


@app.post("/api/collectors/endpoint")
def receive_endpoint_telemetry(batch: EndpointTelemetryBatch) -> dict[str, Any]:
    """Ingest real-world logs streamed directly from Windows/Linux/macOS endpoint collectors."""
    now = utc_now()
    agent_id = f"AGT-{batch.os_type.upper()}-{batch.hostname.upper()}"
    with get_conn() as conn:
        existing = conn.execute("SELECT events_received, status FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
        prev_cnt = existing["events_received"] if existing else 0
        cur_status = existing["status"] if (existing and existing["status"] == "isolated") else "online"
        new_cnt = prev_cnt + len(batch.events)
        conn.execute(
            """
            INSERT INTO endpoint_agents (agent_id, hostname, os_type, ip_address, agent_version, tenant_id, events_received, status, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
                ip_address = excluded.ip_address,
                agent_version = excluded.agent_version,
                tenant_id = excluded.tenant_id,
                events_received = ?,
                status = ?,
                last_seen = excluded.last_seen
            """,
            (agent_id, batch.hostname, batch.os_type, batch.ip_address, batch.agent_version, batch.tenant_id, new_cnt, cur_status, now, new_cnt, cur_status),
        )

        host_key = f"host:{batch.hostname}"
        conn.execute(
            """
            INSERT INTO entity_states (entity_key, entity_type, display_name, status, details_json, updated_at)
            VALUES (?, 'host', ?, ?, ?, ?)
            ON CONFLICT(entity_key) DO UPDATE SET
                status = excluded.status,
                details_json = excluded.details_json,
                updated_at = excluded.updated_at
            """,
            (host_key, batch.hostname, cur_status, json.dumps({"category": "endpoint", "origin": "endpoint", "agent_id": agent_id}), now),
        )

        ingested = []
        incident_ids = set()
        for ev in batch.events:
            ev_obj = dict(ev) if isinstance(ev, dict) else {"message": str(ev)}
            ev_obj.setdefault("host", batch.hostname)
            ev_src = str(ev_obj.get("source") or f"endpoint:{batch.os_type.lower()}")
            if ev_obj.get("event_type") == "agent_heartbeat":
                continue
            res = detector.analyze_and_ingest(
                conn=conn,
                source=ev_src,
                raw_log=ev_obj,
                scenario_id=f"ENDPOINT-{batch.hostname}",
                auto_correlate=True,
                auto_soar=False,
                tenant_id=batch.tenant_id,
            )
            ingested.append(res)
            if res.get("incident_id"):
                incident_ids.add(res["incident_id"])

        record_audit(
            conn,
            agent_id,
            "ENDPOINT_BATCH_INGESTED",
            batch.hostname,
            f"os={batch.os_type}, events={len(batch.events)}, alerts={len(ingested)}",
        )
        return {
            "agent_id": agent_id,
            "hostname": batch.hostname,
            "device_status": cur_status,
            "events_received": len(batch.events),
            "alerts_created": len(ingested),
            "incident_ids": sorted(incident_ids),
            "results": ingested,
        }


@app.get("/api/collectors/agents")
def list_endpoint_agents() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM endpoint_agents ORDER BY last_seen DESC").fetchall()
        return [dict(r) for r in rows]


@app.post("/api/collectors/agents/{agent_id}/action")
def manage_endpoint_agent(agent_id: str, req: AgentActionRequest) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint agent not found")
        now = utc_now()
        new_status = "isolated" if req.action == "isolate" else "online" if req.action == "release" else row["status"]
        conn.execute("UPDATE endpoint_agents SET status = ?, last_seen = ? WHERE agent_id = ?", (new_status, now, agent_id))
        host_key = f"host:{row['hostname']}"
        conn.execute(
            """
            INSERT INTO entity_states (entity_key, entity_type, display_name, status, details_json, updated_at)
            VALUES (?, 'host', ?, ?, ?, ?)
            ON CONFLICT(entity_key) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
            """,
            (host_key, row["hostname"], new_status, json.dumps({"agent_id": agent_id}), now),
        )
        record_audit(conn, req.approved_by, f"DEVICE_{req.action.upper()}", agent_id, f"host={row['hostname']} status={new_status}")
        return {"agent_id": agent_id, "hostname": row["hostname"], "status": new_status, "action": req.action, "updated_at": now}


@app.delete("/api/collectors/agents/{agent_id}")
def delete_endpoint_agent(agent_id: str) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint agent not found")
        conn.execute("DELETE FROM endpoint_agents WHERE agent_id = ?", (agent_id,))
        conn.execute("DELETE FROM entity_states WHERE entity_key = ?", (f"host:{row['hostname']}",))
        record_audit(conn, "SOC Admin", "DEVICE_REMOVED", agent_id, f"host={row['hostname']}")
        return {"status": "deleted", "agent_id": agent_id, "hostname": row["hostname"]}


@app.get("/api/collectors/scripts/{kind}")
def get_collector_script(kind: str) -> PlainTextResponse:
    collectors_dir = Path(__file__).resolve().parent.parent / "collectors"
    if kind == "windows":
        p = collectors_dir / "windows_endpoint_collector.ps1"
    elif kind == "linux":
        p = collectors_dir / "linux_endpoint_collector.py"
    elif kind == "mobile":
        p = collectors_dir / "mobile_endpoint_collector.py"
    else:
        raise HTTPException(status_code=404, detail="Unknown collector script kind (use windows, linux, or mobile)")
    if not p.exists():
        raise HTTPException(status_code=404, detail="Collector script file missing")
    return PlainTextResponse(p.read_text(encoding="utf-8"), media_type="text/plain")


@app.post("/api/system/purge-simulated")
def purge_simulated_data() -> dict[str, Any]:
    with get_conn() as conn:
        stats = _purge_simulated_data(conn)
        record_audit(conn, "SOC Admin", "SIMULATED_DATA_PURGED", "system", json.dumps(stats))
        return {"status": "purged", **stats}


@app.post("/api/system/reset-demo")
def reset_demo(seed_default: bool = Query(default=False)) -> dict[str, Any]:
    with get_conn() as conn:
        conn.executescript(
            """
            DELETE FROM incident_alerts;
            DELETE FROM incidents;
            DELETE FROM alerts;
            DELETE FROM playbook_runs;
            DELETE FROM entity_states;
            DELETE FROM audit_logs;
            UPDATE iocs SET hit_count = 0;
            """
        )
        if seed_default:
            scenarios.seed_initial_demo_scenario(conn)
        record_audit(conn, "SOC Admin", "DEMO_RESET", "system", f"seed_default={seed_default}")
        return {"status": "reset_complete", "seed_default": seed_default}


@app.get("/api/settings/llm")
def get_llm_settings() -> dict[str, Any]:
    with get_conn() as conn:
        return ai_engine.get_llm_config(conn)


@app.put("/api/settings/llm")
def put_llm_settings(req: LLMConfigUpdate) -> dict[str, Any]:
    with get_conn() as conn:
        return ai_engine.update_llm_config(
            conn=conn,
            provider=req.provider,
            model=req.model,
            endpoint_url=req.endpoint_url,
            api_key=req.api_key,
        )


@app.post("/api/settings/llm/test")
def test_llm_integration() -> dict[str, Any]:
    with get_conn() as conn:
        return ai_engine.test_llm_connection(conn)


@app.get("/api/audit")
def get_audit_logs() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100").fetchall()
        return [dict(r) for r in rows]
