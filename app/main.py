from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.db import get_conn, init_db, json_loads, record_audit, utc_now
from app.engine import ai_engine, detector, scenarios, soar, splunk_connector, threat_intel
from app.models import (
    AIChatRequest,
    AIInvestigateRequest,
    AlertStatusUpdate,
    IOCCreateRequest,
    IOCEnrichRequest,
    IncidentStatusUpdate,
    LLMConfigUpdate,
    LogIngestRequest,
    PlaybookApproveRequest,
    PlaybookRunRequest,
    PlaybookToggleRequest,
    ScenarioRunRequest,
    SplunkConfigUpdate,
    SplunkPullRequest,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def bootstrap_platform() -> None:
    init_db()
    with get_conn() as conn:
        threat_intel.seed_threat_intel(conn)
        soar.seed_playbooks(conn)
        if os.environ.get("AEGIS_SKIP_DEMO_SEED") != "1":
            scenarios.seed_initial_demo_scenario(conn)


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

        open_incidents = sum(1 for i in incidents if i["status"] in ("open", "investigating"))
        contained_incidents = sum(1 for i in incidents if i["status"] in ("contained", "resolved"))
        contained_entities = sum(
            1 for e in entities if e["status"] in ("locked", "isolated", "quarantined", "sinkholed", "blocked")
        )
        ioc_total = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()["c"]
        playbooks_enabled = conn.execute("SELECT COUNT(*) AS c FROM playbooks WHERE enabled = 1").fetchone()["c"]
        containment_rate = round((contained_incidents / len(incidents)) * 100) if incidents else 100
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
                "high_alerts": sev_counts["high"],
                "ioc_hits": total_ioc_hits,
                "ioc_total": ioc_total,
                "playbooks_enabled": playbooks_enabled,
                "contained_entities": contained_entities,
                "avg_risk_score": round(risk_sum / len(alerts)) if alerts else 0,
                "avg_ml_score": round(ml_sum / len(alerts)) if alerts else 0,
                "ml_anomalies": ml_anomalies,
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
                    "status": a["status"],
                    "mitre_techniques": json_loads(a["mitre_techniques_json"], []),
                    "created_at": a["created_at"],
                }
                for a in alerts[:15]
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
                    "scenario_id": i["scenario_id"],
                    "mitre_chain": json_loads(i["mitre_chain_json"], []),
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
    tenant_id: Annotated[str, Query()] = "",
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
        sql += " ORDER BY created_at DESC LIMIT 100"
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
        row = conn.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        now = utc_now()
        conn.execute("UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?", (req.status, now, alert_id))
        record_audit(
            conn,
            "SOC Analyst",
            "ALERT_STATUS_UPDATED",
            alert_id,
            f"status={req.status}" + (f" note={req.analyst_note}" if req.analyst_note else ""),
        )
        return {"id": alert_id, "status": req.status, "updated_at": now}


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
        row = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        now = utc_now()
        conn.execute("UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?", (req.status, now, incident_id))
        record_audit(
            conn,
            "SOC Analyst",
            "INCIDENT_STATUS_UPDATED",
            incident_id,
            f"status={req.status}" + (f" note={req.analyst_note}" if req.analyst_note else ""),
        )
        return {"id": incident_id, "status": req.status, "updated_at": now}


@app.post("/api/ai/investigate")
def ai_investigate(req: AIInvestigateRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            brief = ai_engine.investigate_incident(conn, req.incident_id)
            return {"incident_id": req.incident_id, "ai_brief": brief}
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/investigate/{incident_id}")
def start_investigation_alias(incident_id: str) -> dict[str, Any]:
    return ai_investigate(AIInvestigateRequest(incident_id=incident_id))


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
def get_iocs(search: str = Query(default=""), ioc_type: str = Query(default="")) -> list[dict[str, Any]]:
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
def mitre_heatmap() -> list[dict[str, Any]]:
    with get_conn() as conn:
        return threat_intel.get_mitre_heatmap(conn)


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


@app.post("/api/system/reset-demo")
def reset_demo(seed_default: bool = Query(default=True)) -> dict[str, Any]:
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


@app.get("/api/audit")
def get_audit_logs() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100").fetchall()
        return [dict(r) for r in rows]
