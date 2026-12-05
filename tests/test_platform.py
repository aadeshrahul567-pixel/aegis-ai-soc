from __future__ import annotations

from pathlib import Path

import pytest

from app import main
from app.models import (
    AIChatRequest,
    AIInvestigateRequest,
    IOCCreateRequest,
    IOCEnrichRequest,
    LLMConfigUpdate,
    LogIngestRequest,
    PlaybookRunRequest,
    ScenarioRunRequest,
)


@pytest.fixture()
def soc_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_aegis_soc.db"
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    monkeypatch.setenv("AEGIS_SKIP_DEMO_SEED", "1")
    main.bootstrap_platform()
    return main


def test_health_ui_and_routes_registered(soc_env):
    assert soc_env.health() == {"status": "ok", "service": "AegisAI SOC"}

    ui_resp = soc_env.serve_ui()
    ui_html = Path(ui_resp.path).read_text(encoding="utf-8")
    assert "AegisAI SOC" in ui_html

    route_paths = {r.path for r in soc_env.app.routes}
    for expected in (
        "/api/health",
        "/api/dashboard",
        "/api/ingest",
        "/api/alerts",
        "/api/incidents",
        "/api/ai/investigate",
        "/api/ai/chat",
        "/api/iocs",
        "/api/iocs/enrich",
        "/api/mitre",
        "/api/playbooks",
        "/api/playbooks/run",
        "/api/scenarios",
        "/api/scenarios/run",
        "/api/settings/llm",
    ):
        assert expected in route_paths


def test_all_four_enterprise_scenarios_and_soar(soc_env):
    scn_list = soc_env.get_scenarios()
    assert len(scn_list) == 4

    expected_playbooks = {
        "SCN-IDENTITY-ATO": "PB-IDENTITY-LOCKDOWN",
        "SCN-ENDPOINT-RANSOM": "PB-ENDPOINT-ISOLATE",
        "SCN-CLOUD-EXFIL": "PB-CLOUD-IAM-CONTAIN",
        "SCN-SUPPLY-C2": "PB-NET-C2-SINKHOLE",
    }

    for scn in scn_list:
        sid = scn["id"]
        body = soc_env.run_scenario(ScenarioRunRequest(scenario_id=sid))
        assert body["stages_replayed"] == scn["stage_count"]
        assert len(body["incident_ids"]) == 1
        inc_id = body["incident_ids"][0]

        detail = soc_env.get_incident_detail(inc_id)
        assert detail["incident"]["risk_score"] >= 70
        assert len(detail["alerts"]) == scn["stage_count"]
        assert len(detail["incident"]["mitre_chain"]) >= 2

        inv_res = soc_env.ai_investigate(AIInvestigateRequest(incident_id=inc_id))
        assert "executive_summary" in inv_res["ai_brief"]

        chat_res = soc_env.ai_chat(
            AIChatRequest(incident_id=inc_id, question="Give me containment steps and blast radius")
        )
        assert len(chat_res["answer"]) > 20

        pb_id = expected_playbooks[sid]
        dry = soc_env.run_playbook(PlaybookRunRequest(playbook_id=pb_id, incident_id=inc_id, mode="dry_run"))
        assert dry["status"] == "completed_dry_run"

        live = soc_env.run_playbook(PlaybookRunRequest(playbook_id=pb_id, incident_id=inc_id, mode="simulate_live"))
        assert live["status"] == "completed_live_sim"

        updated_inc = soc_env.get_incident_detail(inc_id)["incident"]
        assert updated_inc["status"] == "contained"

        graph = soc_env.get_incident_graph(inc_id)
        assert graph["incident_id"] == inc_id
        assert len(graph["nodes"]) >= 2
        assert len(graph["edges"]) >= 1

        exported = soc_env.export_incident_report(inc_id)
        assert exported["platform"] == "AegisAI SOC & Threat Intelligence"
        assert exported["incident"]["id"] == inc_id

    dash = soc_env.get_dashboard()
    assert dash["kpis"]["total_incidents"] == 4
    assert dash["kpis"]["contained_incidents"] == 4
    assert dash["kpis"]["containment_rate"] == 100
    assert dash["kpis"]["ioc_hits"] > 0
    assert dash["kpis"]["contained_entities"] >= 4
    assert len(dash["timeline_series"]) > 0


def test_ioc_enrichment_custom_ioc_and_mitre(soc_env):
    data = soc_env.enrich_ioc(
        IOCEnrichRequest(
            query="Outbound beacon from 185.220.101.47 to cdn-telemetry-sync.xyz via auth-helper-utils@2.4.1"
        )
    )
    assert data["malicious_matches"] >= 3

    added = soc_env.upsert_ioc(
        IOCCreateRequest(
            indicator="203.0.113.77",
            ioc_type="ip",
            threat_level="critical",
            confidence=95,
            tags=["apt-test"],
            mitre_techniques=["T1071.001"],
            description="Test APT C2 IP",
        )
    )
    assert added["indicator"] == "203.0.113.77"

    ing_data = soc_env.ingest_log(
        LogIngestRequest(
            source="firewall",
            raw_log={"src_ip": "10.0.0.12", "dst_ip": "203.0.113.77", "event_type": "c2_beacon"},
        )
    )
    assert ing_data["severity"] in ("high", "critical")
    assert any(m["indicator"] == "203.0.113.77" for m in ing_data["ioc_matches"])

    mitre = soc_env.mitre_heatmap()
    assert any(
        t["alert_count"] > 0
        for col in mitre
        for t in col["techniques"]
        if t["id"] == "T1071.001"
    )


def test_llm_settings_and_remote_fallback(soc_env):
    put_res = soc_env.put_llm_settings(
        LLMConfigUpdate(provider="gemini", model="gemini-2.5-flash", api_key="")
    )
    assert put_res["provider"] == "gemini"

    chat_res = soc_env.ai_chat(AIChatRequest(question="Summarize active queue"))
    assert chat_res["fallback_used"] is True
