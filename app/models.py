from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
AlertStatus = Literal["open", "investigating", "contained", "resolved", "false_positive"]
IncidentStatus = Literal["new", "open", "investigating", "containment_pending", "contained", "resolved", "closed"]
LLMProvider = Literal["local_fallback", "gemini", "openai", "ollama"]
PlaybookMode = Literal["dry_run", "simulate_live", "live"]
SplunkMode = Literal["simulated", "live"]
SOARAdapterKind = Literal["slack_webhook", "edr_webhook", "iam_webhook", "generic_webhook"]


UserRole = Literal["admin", "security_engineer", "soc_analyst", "viewer"]
CollectorScope = Literal["endpoint", "splunk", "sentinel", "all"]


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    display_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=12, max_length=128)
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: str = Field(default="", max_length=12)


class MFAVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=12)


class PasswordResetRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)


class PasswordResetConfirmRequest(BaseModel):
    reset_token: str = Field(..., min_length=12, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=128)


class UserRoleUpdateRequest(BaseModel):
    role: Optional[UserRole] = None
    tenant_id: Optional[str] = Field(default=None, min_length=2, max_length=64)
    is_active: Optional[bool] = None
    unlock: Optional[bool] = None


class CollectorTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)
    scope: CollectorScope = "all"


class LogIngestRequest(BaseModel):
    source: str = Field(..., description="Telemetry source e.g. splunk:WinEventLog:Security, okta, crowdstrike, aws_cloudtrail")
    raw_log: dict[str, Any] | str = Field(..., description="Raw event JSON payload or syslog string")
    scenario_id: Optional[str] = Field(default=None, description="Optional scenario tag")
    tenant_id: str = Field(default="acme-corp", description="Tenant / environment identifier")
    auto_correlate: bool = Field(default=True, description="Automatically correlate into incidents")
    auto_soar: bool = Field(default=False, description="Automatically run matching enabled auto-playbooks")


class AlertStatusUpdate(BaseModel):
    status: Optional[AlertStatus] = None
    assigned_analyst: Optional[str] = None
    analyst_note: Optional[str] = None


class IncidentStatusUpdate(BaseModel):
    status: Optional[IncidentStatus] = None
    owner: Optional[str] = None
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
    approved_by: str = "SOC Analyst"
    target_override: Optional[dict[str, Any]] = None


class PlaybookApproveRequest(BaseModel):
    incident_id: str
    approved_by: str = "Tier-3 SOC Lead"
    note: Optional[str] = None


class PlaybookToggleRequest(BaseModel):
    enabled: Optional[bool] = None
    auto_execute: Optional[bool] = None


class DetectionRuleToggleRequest(BaseModel):
    enabled: bool


class AIInvestigateRequest(BaseModel):
    incident_id: str
    action: Literal["investigate", "summary", "explain", "mitre", "report", "remediate"] = "investigate"


class AIChatRequest(BaseModel):
    incident_id: Optional[str] = Field(default=None, max_length=64)
    question: str = Field(..., min_length=1, max_length=1000)


class LLMConfigUpdate(BaseModel):
    provider: LLMProvider
    model: Optional[str] = None
    endpoint_url: Optional[str] = None
    api_key: Optional[str] = None


class SplunkConfigUpdate(BaseModel):
    mode: SplunkMode = "simulated"
    base_url: str = "https://splunk.corp.local:8089"
    default_index: str = "security"
    spl_query: str = 'search index=security OR index=endpoint (EventCode=4625 OR EventCode=4624 OR EventCode=4688 OR "sudo") | head 10'
    verify_ssl: bool = False
    api_token: Optional[str] = None


class SplunkPullRequest(BaseModel):
    spl_query: Optional[str] = None
    limit: int = Field(default=10, ge=1, le=50)
    tenant_id: str = "acme-corp"


class SentinelConfigUpdate(BaseModel):
    mode: SplunkMode = "simulated"
    azure_tenant_id: str = ""
    client_id: str = ""
    workspace_id: str = ""
    kql_query: str = "SecurityAlert | union SecurityEvent | take 20"
    client_secret: Optional[str] = None


class SentinelPullRequest(BaseModel):
    kql_query: Optional[str] = None
    limit: int = Field(default=10, ge=1, le=50)
    tenant_id: str = "acme-corp"


class EndpointTelemetryBatch(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    os_type: Literal["Windows", "Linux", "macOS", "Android", "iOS"] = "Windows"
    ip_address: str = Field(default="127.0.0.1", max_length=64)
    agent_version: str = Field(default="1.0.0", max_length=32)
    tenant_id: str = Field(default="acme-corp", max_length=64)
    events: list[dict[str, Any] | str] = Field(default_factory=list, max_length=100)


class AgentActionRequest(BaseModel):
    action: Literal["isolate", "release", "scan"]
    approved_by: str = "Tier-3 SOC Lead"


class ScenarioRunRequest(BaseModel):
    scenario_id: str
    stage_index: Optional[int] = Field(
        default=None,
        description="If provided, replay only that 0-based stage; otherwise replay full multi-stage attack chain.",
    )
    tenant_id: str = "acme-corp"
    auto_soar: bool = False


class SOARIntegrationRequest(BaseModel):
    kind: SOARAdapterKind
    name: str = Field(..., min_length=2, max_length=80)
    webhook_url: str = Field(..., min_length=8, max_length=500)
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)
    auth_token: str = Field(default="", max_length=500)
    enabled: bool = True


class RAGDocumentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=140)
    category: str = Field(default="general", min_length=2, max_length=40)
    guidance: str = Field(..., min_length=10, max_length=3000)
    techniques: list[str] = Field(default_factory=list, max_length=12)
    spl_query: str = Field(default="", max_length=800)
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)


class MLEvalRunRequest(BaseModel):
    threshold: Optional[float] = Field(default=None, ge=10.0, le=95.0)
    retrain_from_feedback: bool = False


class TIProvidersConfigUpdate(BaseModel):
    virustotal_api_key: Optional[str] = None
    urlscan_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    otx_api_key: Optional[str] = None


class IntelInvestigateRequest(BaseModel):
    indicator: str = Field(..., min_length=2, max_length=1500)
    indicator_type: Literal["auto", "ip", "domain", "url", "hash", "file"] = "auto"
    submit_active_urlscan: bool = False
    urlscan_visibility: Literal["public", "unlisted", "private"] = "unlisted"
    expected_sha256: str = Field(default="", max_length=128)
    file_name: str = Field(default="", max_length=256)
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)


class URLScanSubmitRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=1000)
    visibility: Literal["public", "unlisted", "private"] = "unlisted"
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)


class FileIntegrityCheckRequest(BaseModel):
    file_name: str = Field(..., min_length=1, max_length=256)
    sha256: str = Field(..., min_length=32, max_length=128)
    expected_sha256: str = Field(default="", max_length=128)
    register_baseline: bool = False
    signer_subject: str = Field(default="", max_length=200)
    notes: str = Field(default="", max_length=500)
    tenant_id: str = Field(default="acme-corp", min_length=2, max_length=64)
