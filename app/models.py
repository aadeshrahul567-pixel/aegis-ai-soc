from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
AlertStatus = Literal["open", "investigating", "contained", "resolved", "false_positive"]
IncidentStatus = Literal["open", "investigating", "contained", "resolved"]
LLMProvider = Literal["local_fallback", "gemini", "openai", "ollama"]
PlaybookMode = Literal["dry_run", "simulate_live"]


class LogIngestRequest(BaseModel):
    source: str = Field(..., description="Telemetry source e.g. okta, crowdstrike, aws_cloudtrail, zeek_dns, cicd")
    raw_log: dict[str, Any] | str = Field(..., description="Raw event JSON payload or syslog string")
    scenario_id: Optional[str] = Field(default=None, description="Optional scenario tag")
    auto_correlate: bool = Field(default=True, description="Automatically correlate into incidents")
    auto_soar: bool = Field(default=False, description="Automatically run matching enabled auto-playbooks")


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    analyst_note: Optional[str] = None


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    analyst_note: Optional[str] = None


class IOCCreateRequest(BaseModel):
    indicator: str
    ioc_type: Literal["ip", "domain", "sha256", "url", "package", "email"]
    threat_level: SeverityLevel = "high"
    confidence: int = Field(default=85, ge=0, le=100)
    source_feed: str = "Analyst Submission"
    tags: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    description: str = ""


class IOCEnrichRequest(BaseModel):
    query: str = Field(..., description="Single IOC or raw text/log block to extract & enrich indicators from")


class PlaybookRunRequest(BaseModel):
    playbook_id: str
    incident_id: Optional[str] = None
    alert_id: Optional[str] = None
    mode: PlaybookMode = "dry_run"
    target_override: Optional[dict[str, Any]] = None


class PlaybookToggleRequest(BaseModel):
    enabled: Optional[bool] = None
    auto_execute: Optional[bool] = None


class AIInvestigateRequest(BaseModel):
    incident_id: str


class AIChatRequest(BaseModel):
    incident_id: Optional[str] = None
    question: str


class LLMConfigUpdate(BaseModel):
    provider: LLMProvider
    model: Optional[str] = None
    endpoint_url: Optional[str] = None
    api_key: Optional[str] = None


class ScenarioRunRequest(BaseModel):
    scenario_id: str
    stage_index: Optional[int] = Field(
        default=None,
        description="If provided, replay only that 0-based stage; otherwise replay full multi-stage attack chain.",
    )
    auto_soar: bool = False
