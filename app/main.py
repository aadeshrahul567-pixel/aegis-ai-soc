from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app import auth
from app.db import (
    generate_postgres_rls_ddl,
    get_conn,
    get_request_id,
    init_db,
    json_loads,
    record_audit,
    reset_request_id,
    set_request_id,
    utc_now,
    verify_audit_chain,
)
from app.engine import ai_engine, cyber_agent, detector, ml_detector, rag_kb, scenarios, sentinel_connector, soar, splunk_connector, threat_intel, vt_urlscan
from ml import evaluate as ml_eval
from app.models import (
    AgentActionRequest,
    AIChatRequest,
    AIInvestigateRequest,
    AlertStatusUpdate,
    CollectorTokenCreateRequest,
    DetectionRuleToggleRequest,
    EndpointTelemetryBatch,
    FileIntegrityCheckRequest,
    IOCCreateRequest,
    IOCEnrichRequest,
    IncidentStatusUpdate,
    IntelInvestigateRequest,
    LLMConfigUpdate,
    LogIngestRequest,
    LoginRequest,
    MFAVerifyRequest,
    MLEvalRunRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PlaybookApproveRequest,
    PlaybookRunRequest,
    PlaybookToggleRequest,
    RAGDocumentCreateRequest,
    RegisterRequest,
    SOARIntegrationRequest,
    ScenarioRunRequest,
    SentinelConfigUpdate,
    SentinelPullRequest,
    SplunkConfigUpdate,
    SplunkPullRequest,
    TIProvidersConfigUpdate,
    URLScanSubmitRequest,
    UserRoleUpdateRequest,
)
from app.security import (
    SlidingWindowRateLimiter,
    constant_time_equals,
    is_production_env,
    resolve_client_ip,
    safe_csv_cell,
    safe_error_message,
    validate_production_config,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_REQUEST_BYTES = 2 * 1024 * 1024  # 2 MiB
RATE_LIMITER = SlidingWindowRateLimiter()
SESSION_COOKIE_NAME = "sentinel_session"

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _purge_simulated_data(conn: Any) -> dict[str, int]:
    alerts_del = conn.execute(
        """
        DELETE FROM alerts
        WHERE scenario_id LIKE 'SCN-%'
           OR scenario_id IN ('SPLUNK-SIEM-PULL', 'SPLUNK-SIM-PULL', 'MS-SENTINEL-PULL', 'MS-SENTINEL-SIM-PULL')
        """
    ).rowcount
    inc_del = conn.execute(
        """
        DELETE FROM incidents
        WHERE scenario_id LIKE 'SCN-%'
           OR scenario_id IN ('SPLUNK-SIEM-PULL', 'SPLUNK-SIM-PULL', 'MS-SENTINEL-PULL', 'MS-SENTINEL-SIM-PULL')
        """
    ).rowcount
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
    validate_production_config()
    init_db()
    with get_conn() as conn:
        threat_intel.seed_threat_intel(conn)
        soar.seed_playbooks(conn)
        auth.bootstrap_security(conn)
        if os.environ.get("AEGIS_SEED_DEMO") == "1":
            scenarios.seed_initial_demo_scenario(conn)
        else:
            _purge_simulated_data(conn)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap_platform()
    yield


app = FastAPI(
    title="SentinelAI — Enterprise AI-Powered Security Operations Platform",
    version="2.5.0",
    lifespan=lifespan,
    docs_url=None if is_production_env() else "/docs",
    redoc_url=None,
)

allowed_origins = [o.strip() for o in os.environ.get("SENTINEL_ALLOWED_ORIGINS", "").split(",") if o.strip()]
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Collector-Token", "X-Request-ID"],
    )


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    return resolve_client_ip(peer, request.headers.get("x-forwarded-for", ""))


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    req_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4().hex[:12]}"
    ctx_tok = set_request_id(req_id)
    try:
        content_len = request.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > MAX_REQUEST_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request payload exceeds 2 MiB limit.", "request_id": req_id})

        path = request.url.path
        ip = _client_ip(request)
        if path.startswith("/api/"):
            if path.startswith("/api/auth/"):
                ok, retry = RATE_LIMITER.allow(f"auth:{ip}", limit=15, window_seconds=60)
            elif path.startswith("/api/ai/") or path.startswith("/api/investigate/"):
                ok, retry = RATE_LIMITER.allow(f"ai:{ip}", limit=30, window_seconds=60)
            elif path.startswith("/api/collectors/"):
                ok, retry = RATE_LIMITER.allow(f"coll:{ip}", limit=180, window_seconds=60)
            else:
                ok, retry = RATE_LIMITER.allow(f"api:{ip}", limit=300, window_seconds=60)
            if not ok:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Retry shortly.", "request_id": req_id},
                    headers={"Retry-After": str(retry)},
                )

        response = await call_next(request)
    except Exception:
        return JSONResponse(status_code=500, content={"detail": "Internal server error", "request_id": req_id})
    finally:
        reset_request_id(ctx_tok)

    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = CSP_POLICY
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    elif path in ("/", "/mobile", "/mobile-agent") or path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    if is_production_env() or request.headers.get("x-forwarded-proto", "").lower() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    rid = get_request_id() or f"req-{uuid.uuid4().hex[:8]}"
    detail = "Internal server error" if is_production_env() else safe_error_message(exc)
    return JSONResponse(status_code=500, content={"detail": detail, "request_id": rid})


# --- AUTHENTICATION & RBAC DEPENDENCIES ---
def get_current_user(request: Request) -> auth.UserContext:
    auth_header = request.headers.get("authorization", "")
    raw_token = ""
    auth_via = "cookie"
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
        auth_via = "bearer"
    else:
        raw_token = request.cookies.get(SESSION_COOKIE_NAME, "")
        auth_via = "cookie"

    with get_conn() as conn:
        user = auth.resolve_session_user(conn, raw_token, auth_via=auth_via)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required.")

        if auth_via == "cookie" and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf_hdr = request.headers.get("x-csrf-token", "")
            if not csrf_hdr or not constant_time_equals(csrf_hdr, user.csrf_token):
                record_audit(conn, user.email, "CSRF_BLOCKED", request.url.path, f"method={request.method}", result="denied", tenant_id=user.tenant_id)
                conn.commit()
                raise HTTPException(status_code=403, detail="CSRF token missing or invalid.")
        return user


def require_viewer(user: auth.UserContext = Depends(get_current_user)) -> auth.UserContext:
    auth.check_role(user, ("admin", "security_engineer", "soc_analyst", "viewer"))
    return user


def require_analyst(user: auth.UserContext = Depends(get_current_user)) -> auth.UserContext:
    auth.check_role(user, ("admin", "security_engineer", "soc_analyst"))
    return user


def require_engineer(user: auth.UserContext = Depends(get_current_user)) -> auth.UserContext:
    auth.check_role(user, ("admin", "security_engineer"))
    return user


def require_admin(user: auth.UserContext = Depends(get_current_user)) -> auth.UserContext:
    auth.check_role(user, ("admin",))
    return user


def _resolve_collector_auth(request: Request, required_scope: str) -> tuple[str, str]:
    """Authenticate either an explicit scoped collector token OR an admin/engineer session."""
    coll_tok = request.headers.get("x-collector-token", "").strip()
    auth_hdr = request.headers.get("authorization", "").strip()
    if not coll_tok and auth_hdr.lower().startswith("bearer "):
        candidate = auth_hdr[7:].strip()
        if candidate.startswith("stl_") or os.environ.get("SENTINEL_COLLECTOR_TOKEN") == candidate:
            coll_tok = candidate

    with get_conn() as conn:
        if coll_tok:
            tok_row = auth.verify_collector_token(conn, coll_tok, required_scope=required_scope)
            return tok_row["tenant_id"], f"collector:{tok_row['id']}"

        # Also check authenticated engineer/admin session
        session_tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else request.cookies.get(SESSION_COOKIE_NAME, "")
        user = auth.resolve_session_user(conn, session_tok, auth_via="bearer" if auth_hdr else "cookie")
        if user and user.role in ("admin", "security_engineer", "soc_analyst"):
            if user.auth_via == "cookie":
                csrf_hdr = request.headers.get("x-csrf-token", "")
                if not csrf_hdr or not constant_time_equals(csrf_hdr, user.csrf_token):
                    raise HTTPException(status_code=403, detail="CSRF token missing or invalid.")
            return (user.tenant_id if user.tenant_id != "all" else "acme-corp"), user.email

    raise HTTPException(status_code=401, detail="Collector token (X-Collector-Token) or authenticated analyst session required.")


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
    return {"status": "ok", "service": "SentinelAI SOC", "version": "2.5.0"}


# --- AUTHENTICATION ENDPOINTS ---
@app.post("/api/auth/register")
def register_account(req: RegisterRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            return auth.register_user(conn, req.email, req.display_name, req.password, tenant_id=req.tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/auth/login")
def login_account(req: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    with get_conn() as conn:
        res = auth.authenticate_user(
            conn=conn,
            email=req.email,
            password=req.password,
            totp_code=req.totp_code,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent", ""),
        )
        is_https = is_production_env() or request.headers.get("x-forwarded-proto", "").lower() == "https"
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=res["session_token"],
            httponly=True,
            samesite="lax",
            secure=is_https,
            max_age=auth.SESSION_HOURS * 3600,
            path="/",
        )
        return {
            "user": res["user"],
            "csrf_token": res["csrf_token"],
            "expires_at": res["expires_at"],
        }


@app.post("/api/auth/logout")
def logout_account(request: Request, response: Response, current_user: auth.UserContext = Depends(get_current_user)) -> dict[str, str]:
    raw_tok = request.cookies.get(SESSION_COOKIE_NAME, "")
    if not raw_tok:
        hdr = request.headers.get("authorization", "")
        if hdr.lower().startswith("bearer "):
            raw_tok = hdr[7:].strip()
    with get_conn() as conn:
        auth.revoke_session(conn, raw_tok, actor=current_user.email)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def get_me(current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    return {
        "user": {
            "id": current_user.id,
            "email": current_user.email,
            "display_name": current_user.display_name,
            "role": current_user.role,
            "tenant_id": current_user.tenant_id,
            "mfa_enabled": current_user.mfa_enabled,
        },
        "csrf_token": current_user.csrf_token,
    }


@app.post("/api/auth/mfa/setup")
def mfa_setup(current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return auth.setup_mfa(conn, current_user)


@app.post("/api/auth/mfa/enable")
def mfa_enable(req: MFAVerifyRequest, current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return auth.enable_mfa(conn, current_user, req.code)


@app.post("/api/auth/password-reset/request")
def password_reset_request(req: PasswordResetRequest) -> dict[str, Any]:
    with get_conn() as conn:
        return auth.request_password_reset(conn, req.email)


@app.post("/api/auth/password-reset/confirm")
def password_reset_confirm(req: PasswordResetConfirmRequest) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            return auth.confirm_password_reset(conn, req.reset_token, req.new_password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- ADMIN: USERS, COLLECTOR TOKENS, AUDIT CHAIN & DB RLS ---
@app.get("/api/admin/users")
def list_users(_current_user: auth.UserContext = Depends(require_admin)) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, email, display_name, role, tenant_id, is_active, mfa_enabled, failed_attempts, locked_until, created_at FROM users ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


@app.patch("/api/admin/users/{user_id}")
def update_user_account(user_id: str, req: UserRoleUpdateRequest, current_user: auth.UserContext = Depends(require_admin)) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found")
        new_role = req.role or row["role"]
        new_tenant = req.tenant_id or row["tenant_id"]
        new_active = int(req.is_active) if req.is_active is not None else row["is_active"]
        failed = 0 if req.unlock else row["failed_attempts"]
        locked = "" if req.unlock else row["locked_until"]
        now = utc_now()
        conn.execute(
            "UPDATE users SET role = ?, tenant_id = ?, is_active = ?, failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
            (new_role, new_tenant, new_active, failed, locked, now, user_id),
        )
        if not new_active:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
        record_audit(conn, current_user.email, "USER_UPDATED", user_id, f"role={new_role}, tenant={new_tenant}, active={new_active}")
        return {"id": user_id, "role": new_role, "tenant_id": new_tenant, "is_active": bool(new_active)}


@app.get("/api/admin/collector-tokens")
def list_collector_tokens(current_user: auth.UserContext = Depends(require_engineer)) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        if scoped_tenant and scoped_tenant != "all":
            rows = conn.execute(
                "SELECT id, name, tenant_id, token_prefix, scope, is_active, created_by, last_used_at, created_at FROM collector_tokens WHERE tenant_id = ? ORDER BY created_at DESC",
                (scoped_tenant,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, name, tenant_id, token_prefix, scope, is_active, created_by, last_used_at, created_at FROM collector_tokens ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/admin/collector-tokens")
def create_collector_token_route(req: CollectorTokenCreateRequest, current_user: auth.UserContext = Depends(require_engineer)) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        return auth.create_collector_token(conn, req.name, scoped_tenant, req.scope, actor=current_user.email)


@app.delete("/api/admin/collector-tokens/{token_id}")
def revoke_collector_token_route(token_id: str, current_user: auth.UserContext = Depends(require_engineer)) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM collector_tokens WHERE id = ?", (token_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Collector token not found")
        auth.enforce_tenant(current_user, row["tenant_id"])
        conn.execute("UPDATE collector_tokens SET is_active = 0 WHERE id = ?", (token_id,))
        record_audit(conn, current_user.email, "COLLECTOR_TOKEN_REVOKED", token_id, f"name={row['name']}", tenant_id=row["tenant_id"])
        return {"status": "revoked", "id": token_id}


@app.get("/api/admin/postgres-rls-ddl")
def get_postgres_rls_template(_current_user: auth.UserContext = Depends(require_admin)) -> PlainTextResponse:
    return PlainTextResponse(generate_postgres_rls_ddl(), media_type="text/plain")


def _minutes_between(start_iso: str, end_iso: str) -> float | None:
    try:
        s = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
        e = datetime.fromisoformat(end_iso.replace("Z", "+00:00"))
        diff = (e - s).total_seconds() / 60.0
        return max(0.1, diff)
    except Exception:
        return None
@app.get("/api/dashboard")
def get_dashboard(
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, tenant_id)
    with get_conn() as conn:
        if scoped_tenant:
            alerts = conn.execute("SELECT * FROM alerts WHERE tenant_id = ? ORDER BY created_at DESC", (scoped_tenant,)).fetchall()
            incidents = conn.execute("SELECT * FROM incidents WHERE tenant_id = ? ORDER BY risk_score DESC, updated_at DESC", (scoped_tenant,)).fetchall()
            agents_cnt = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents WHERE tenant_id = ?", (scoped_tenant,)).fetchone()["c"]
        else:
            alerts = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC").fetchall()
            incidents = conn.execute("SELECT * FROM incidents ORDER BY risk_score DESC, updated_at DESC").fetchall()
            agents_cnt = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents").fetchone()["c"]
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
        containment_rate = round((contained_incidents / len(incidents)) * 100) if incidents else 0
        mttr_samples = [
            _minutes_between(i["created_at"], i["updated_at"])
            for i in incidents
            if i["status"] in ("contained", "resolved", "closed")
        ]
        valid_mttr = [m for m in mttr_samples if m is not None]
        mttr_minutes = round(sum(valid_mttr) / len(valid_mttr), 1) if valid_mttr else 0

        mttd_samples = [
            _minutes_between(a["created_at"], a["updated_at"])
            for a in alerts
        ]
        valid_mttd = [m for m in mttd_samples if m is not None]
        mttd_minutes = round(sum(valid_mttd) / len(valid_mttd), 1) if valid_mttd else 0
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
            "tenant_id": scoped_tenant or "all",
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
                "endpoint_agents_count": agents_cnt,
                "contained_entities": contained_entities,
                "avg_risk_score": round(risk_sum / len(alerts)) if alerts else 0,
                "avg_ml_score": round(ml_sum / len(alerts)) if alerts else 0,
                "ml_anomalies": ml_anomalies,
                "mttr_minutes": mttr_minutes,
                "mttd_minutes": mttd_minutes,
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
def get_metrics(
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    return get_dashboard(tenant_id=tenant_id, current_user=current_user)["kpis"]


@app.post("/api/ingest")
@app.post("/api/events")
def ingest_log(
    req: LogIngestRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        return detector.analyze_and_ingest(
            conn=conn,
            source=req.source,
            raw_log=req.raw_log,
            scenario_id=req.scenario_id,
            auto_correlate=req.auto_correlate,
            auto_soar=req.auto_soar,
            tenant_id=scoped_tenant,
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
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
    current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, tenant_id)
    with get_conn() as conn:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if scoped_tenant:
            sql += " AND tenant_id = ?"
            params.append(scoped_tenant)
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
        sql += f" ORDER BY {col} {direction} LIMIT ? OFFSET ?"
        params.extend([limit, offset])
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
def update_alert_status(
    alert_id: str,
    req: AlertStatusUpdate,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        auth.enforce_tenant(current_user, row["tenant_id"])
        now = utc_now()
        new_status = req.status or row["status"]
        new_analyst = req.assigned_analyst or row["assigned_analyst"]
        conn.execute(
            "UPDATE alerts SET status = ?, assigned_analyst = ?, updated_at = ? WHERE id = ?",
            (new_status, new_analyst, now, alert_id),
        )
        record_audit(
            conn,
            current_user.email,
            "ALERT_UPDATED",
            alert_id,
            f"status={new_status}, analyst={new_analyst}" + (f" note={req.analyst_note}" if req.analyst_note else ""),
            tenant_id=row["tenant_id"],
        )
        return {"id": alert_id, "status": new_status, "assigned_analyst": new_analyst, "updated_at": now}


@app.get("/api/incidents")
def get_incidents(
    status: Annotated[str, Query()] = "",
    tenant_id: Annotated[str, Query()] = "",
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, tenant_id)
    with get_conn() as conn:
        sql = """
            SELECT i.*, COUNT(ia.alert_id) AS alert_count
            FROM incidents i
            LEFT JOIN incident_alerts ia ON ia.incident_id = i.id
            WHERE 1=1
        """
        params: list[Any] = []
        if scoped_tenant:
            sql += " AND i.tenant_id = ?"
            params.append(scoped_tenant)
        if status:
            sql += " AND i.status = ?"
            params.append(status)
        sql += " GROUP BY i.id ORDER BY i.risk_score DESC, i.updated_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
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
def get_incident_detail(
    incident_id: str,
    current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    with get_conn() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        auth.enforce_tenant(current_user, inc["tenant_id"])
        alerts = conn.execute(
            """
            SELECT a.* FROM alerts a
            JOIN incident_alerts ia ON ia.alert_id = a.id
            WHERE ia.incident_id = ?
            ORDER BY a.created_at ASC
            """,
            (incident_id,),
        ).fetchall()
        runs = conn.execute("SELECT * FROM playbook_runs WHERE incident_id = ? ORDER BY executed_at DESC", (incident_id,)).fetchall()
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
        {"id": inc["id"], "label": inc["id"], "sublabel": inc["severity"].upper(), "kind": "incident", "status": inc["status"]}
    ]
    edges: list[dict[str, str]] = []

    def add_group(items: list[str], kind: str, prefix: str, relation: str) -> None:
        for val in items[:4]:
            nid = f"{prefix}:{val}"
            nodes.append({"id": nid, "label": val, "sublabel": kind.upper(), "kind": kind, "status": state_map.get(nid, "monitored")})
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
def get_incident_graph(incident_id: str, current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        auth.enforce_tenant(current_user, inc["tenant_id"])
        return _build_incident_graph(conn, inc)


@app.get("/api/incidents/{incident_id}/export")
def export_incident_report(incident_id: str, current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    detail = get_incident_detail(incident_id, current_user=current_user)
    with get_conn() as conn:
        record_audit(conn, current_user.email, "REPORT_EXPORTED", incident_id, "Exported executive incident forensics report", tenant_id=detail["incident"]["tenant_id"])
    return {
        "report_version": "2.5",
        "generated_at": utc_now(),
        "platform": "SentinelAI SOC & Splunk Threat Intelligence",
        **detail,
    }


@app.patch("/api/incidents/{incident_id}")
def update_incident_status(
    incident_id: str,
    req: IncidentStatusUpdate,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        auth.enforce_tenant(current_user, row["tenant_id"])
        now = utc_now()
        new_status = req.status or row["status"]
        new_owner = req.owner or current_user.display_name or row["owner"]
        notes = json_loads(row["analyst_notes_json"], [])
        if req.analyst_note:
            notes.append({"author": current_user.email, "note": req.analyst_note[:1000], "timestamp": now})
        conn.execute(
            "UPDATE incidents SET status = ?, owner = ?, analyst_notes_json = ?, updated_at = ? WHERE id = ?",
            (new_status, new_owner, json.dumps(notes), now, incident_id),
        )
        record_audit(
            conn,
            current_user.email,
            "INCIDENT_UPDATED",
            incident_id,
            f"status={new_status}, owner={new_owner}" + (f" note={req.analyst_note[:120]}" if req.analyst_note else ""),
            tenant_id=row["tenant_id"],
        )
        return {"id": incident_id, "status": new_status, "owner": new_owner, "analyst_notes": notes, "updated_at": now}


@app.post("/api/ai/investigate")
def ai_investigate(
    req: AIInvestigateRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    with get_conn() as conn:
        inc = conn.execute("SELECT tenant_id FROM incidents WHERE id = ?", (req.incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        auth.enforce_tenant(current_user, inc["tenant_id"])
        brief = ai_engine.investigate_incident(conn, req.incident_id, action=req.action, actor=current_user.email)
        return {"incident_id": req.incident_id, "ai_brief": brief}


@app.get("/api/investigations")
def list_investigations(
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    incs = get_incidents(tenant_id=tenant_id, current_user=current_user)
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
def start_investigation_alias(
    incident_id: str,
    req: AIInvestigateRequest | None = None,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    action = req.action if req else "investigate"
    return ai_investigate(AIInvestigateRequest(incident_id=incident_id, action=action), current_user=current_user)


@app.get("/api/investigate/{incident_id}")
def get_investigation_alias(incident_id: str, current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    detail = get_incident_detail(incident_id, current_user=current_user)
    return {"incident_id": incident_id, "ai_brief": detail["incident"]["ai_brief"], "alerts": detail["alerts"]}


@app.post("/api/ai/chat")
def ai_chat(req: AIChatRequest, current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        if req.incident_id:
            inc = conn.execute("SELECT tenant_id FROM incidents WHERE id = ?", (req.incident_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            auth.enforce_tenant(current_user, inc["tenant_id"])
        try:
            return cyber_agent.query_hardened_agent(
                conn=conn,
                question=req.question,
                incident_id=req.incident_id,
                tenant_scope=auth.enforce_tenant(current_user, ""),
                actor=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/agent/hunt")
def run_cyber_agent_hunt(current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, "") or "all"
    with get_conn() as conn:
        return cyber_agent.run_autonomous_hunt(conn, tenant_scope=scoped_tenant, actor=current_user.email)


@app.get("/api/agent/status")
def get_cyber_agent_status(current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, "") or "all"
    with get_conn() as conn:
        last = conn.execute("SELECT * FROM audit_logs WHERE action = 'CYBER_AGENT_HUNT' ORDER BY timestamp DESC LIMIT 1").fetchone()
        blocked = conn.execute("SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'PROMPT_JAILBREAK_BLOCKED'").fetchone()["c"]
        return {
            "agent_name": "SentinelAI Autonomous Cyber & Anti-Jailbreak Agent",
            "execution_mode": "READ_ONLY_SANDBOXED",
            "allowed_tools": list(cyber_agent.ALLOWED_AGENT_TOOLS.keys()),
            "jailbreaks_blocked": blocked,
            "tenant_scope": scoped_tenant,
            "last_hunt": dict(last) if last else None,
        }


@app.get("/api/rag/documents")
def list_rag_kb(current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        return rag_kb.list_rag_documents(conn, tenant_id=scoped_tenant)


@app.post("/api/rag/documents")
def create_rag_kb_doc(
    req: RAGDocumentCreateRequest,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "all"
    with get_conn() as conn:
        try:
            return rag_kb.add_rag_document(
                conn=conn,
                title=req.title,
                category=req.category,
                guidance=req.guidance,
                techniques=req.techniques,
                spl_query=req.spl_query,
                tenant_id=scoped_tenant,
                actor=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/ai/usage")
def get_ai_telemetry_usage(current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        return ai_engine.get_llm_usage_summary(conn, tenant_id=scoped_tenant)


@app.get("/api/ml/evaluate")
def get_ml_evaluation(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        history = [dict(r) for r in conn.execute("SELECT * FROM ml_evaluations ORDER BY evaluated_at DESC LIMIT 10").fetchall()]
        det = ml_detector.get_anomaly_detector()
        live_eval = ml_eval.evaluate_detector(detector=det)
        return {"current": live_eval, "history": history}


@app.post("/api/ml/evaluate")
def run_ml_evaluation(
    req: MLEvalRunRequest | None = None,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        det = ml_detector.get_anomaly_detector()
        retrain_info = None
        if req and req.retrain_from_feedback:
            retrain_info = det.retrain_from_feedback(conn)
        result = ml_eval.evaluate_and_record(
            conn=conn,
            actor=current_user.email,
            threshold=req.threshold if req else None,
        )
        if retrain_info:
            result["retrain_summary"] = retrain_info
        return result


@app.get("/api/iocs")
@app.get("/api/threat-intelligence")
def get_iocs(
    search: Annotated[str, Query()] = "",
    ioc_type: Annotated[str, Query()] = "",
    _current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    with get_conn() as conn:
        return threat_intel.list_iocs(conn, search=search, ioc_type=ioc_type)


@app.post("/api/iocs")
def upsert_ioc(req: IOCCreateRequest, current_user: auth.UserContext = Depends(require_analyst)) -> dict[str, Any]:
    with get_conn() as conn:
        res = threat_intel.add_ioc(conn, req.model_dump())
        record_audit(conn, current_user.email, "IOC_UPSERTED", req.indicator, f"type={req.ioc_type}, level={req.threat_level}", tenant_id=current_user.tenant_id)
        return res


@app.post("/api/iocs/enrich")
def enrich_ioc(req: IOCEnrichRequest, _current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return threat_intel.enrich_indicators(conn, req.query)


@app.get("/api/intel/providers")
def get_ti_providers(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return vt_urlscan.get_ti_provider_config(conn, include_secrets=False)


@app.put("/api/intel/providers")
def save_ti_providers(
    req: TIProvidersConfigUpdate,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        return vt_urlscan.update_ti_provider_config(
            conn=conn,
            virustotal_api_key=req.virustotal_api_key,
            urlscan_api_key=req.urlscan_api_key,
            abuseipdb_api_key=req.abuseipdb_api_key,
            otx_api_key=req.otx_api_key,
            actor=current_user.email,
        )


@app.post("/api/intel/providers/{provider}/test")
def test_ti_provider_connection(
    provider: str,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        res = vt_urlscan.test_ti_provider(conn, provider)
        record_audit(conn, current_user.email, "TI_PROVIDER_TESTED", provider, f"ok={res.get('ok')}")
        return res


@app.post("/api/intel/investigate")
def investigate_indicator_endpoint(
    req: IntelInvestigateRequest,
    current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            return vt_urlscan.investigate_indicator_deep(
                conn=conn,
                indicator=req.indicator,
                indicator_type=req.indicator_type,
                submit_active_urlscan=req.submit_active_urlscan,
                urlscan_visibility=req.urlscan_visibility,
                expected_sha256=req.expected_sha256,
                file_name=req.file_name,
                tenant_id=scoped_tenant,
                actor=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/intel/urlscan/submit")
def submit_urlscan_endpoint(
    req: URLScanSubmitRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            return vt_urlscan.submit_urlscan(
                conn=conn,
                target_url=req.url,
                visibility=req.visibility,
                tenant_id=scoped_tenant,
                actor=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/intel/urlscan/{scan_uuid}")
def get_urlscan_result_endpoint(
    scan_uuid: str,
    _current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            return vt_urlscan.fetch_urlscan_result(conn, scan_uuid)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/intel/history")
def get_indicator_history_endpoint(
    indicator: Annotated[str, Query(min_length=1, max_length=500)],
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, tenant_id)
    with get_conn() as conn:
        return vt_urlscan.get_indicator_history(conn, indicator=indicator, tenant_id=scoped_tenant)


@app.get("/api/intel/file-integrity")
def list_file_integrity_endpoint(
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, tenant_id)
    with get_conn() as conn:
        return vt_urlscan.list_file_integrity_baselines(conn, tenant_id=scoped_tenant)


@app.post("/api/intel/file-integrity")
def check_file_integrity_endpoint(
    req: FileIntegrityCheckRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            return vt_urlscan.verify_or_register_file_integrity(
                conn=conn,
                file_name=req.file_name,
                sha256=req.sha256,
                expected_sha256=req.expected_sha256,
                register_baseline=req.register_baseline,
                signer_subject=req.signer_subject,
                notes=req.notes,
                tenant_id=scoped_tenant,
                actor=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/mitre")
@app.get("/api/mitre/techniques")
def mitre_heatmap(_current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
    with get_conn() as conn:
        return threat_intel.get_mitre_heatmap(conn)


@app.get("/api/detection-rules")
def list_detection_rules(_current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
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
def toggle_detection_rule(
    rule_id: str,
    req: DetectionRuleToggleRequest,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM detection_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Detection rule not found")
        conn.execute("UPDATE detection_rules SET enabled = ? WHERE id = ?", (int(req.enabled), rule_id))
        record_audit(conn, current_user.email, "RULE_TOGGLED", rule_id, f"enabled={req.enabled}")
        return {"id": rule_id, "enabled": req.enabled}


@app.get("/api/assets")
def list_assets(
    include_simulated: Annotated[bool, Query()] = False,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM entity_states ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
        if scoped_tenant:
            alerts = conn.execute("SELECT hostname, src_ip, entities_json, risk_score FROM alerts WHERE tenant_id = ?", (scoped_tenant,)).fetchall()
            agent_hosts = {
                r["hostname"]
                for r in conn.execute("SELECT hostname FROM endpoint_agents WHERE tenant_id = ?", (scoped_tenant,)).fetchall()
            }
        else:
            alerts = conn.execute("SELECT hostname, src_ip, entities_json, risk_score FROM alerts").fetchall()
            agent_hosts = None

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
            if agent_hosts is not None and not rel_scores and dname not in agent_hosts:
                continue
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
def get_integrations_status(current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        sp = splunk_connector.get_splunk_config(conn)
        ms = sentinel_connector.get_sentinel_config(conn)
        llm = ai_engine.get_llm_config(conn)
        ti_cfg = vt_urlscan.get_ti_provider_config(conn)
        ioc_cnt = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()["c"]
        rule_cnt = conn.execute("SELECT COUNT(*) AS c FROM detection_rules WHERE enabled = 1").fetchone()["c"]
        if scoped_tenant:
            agent_cnt = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents WHERE tenant_id = ?", (scoped_tenant,)).fetchone()["c"]
            mobile_cnt = conn.execute("SELECT COUNT(*) AS c FROM endpoint_agents WHERE tenant_id = ? AND os_type IN ('Android', 'iOS')", (scoped_tenant,)).fetchone()["c"]
        else:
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
                "id": "virustotal-v3",
                "name": "VirusTotal API v3 (IP, Hash, File Integrity & CVE)",
                "category": "Threat Intel",
                "status": "connected" if ti_cfg["has_virustotal_key"] else "standby_fallback",
                "configured": ti_cfg["has_virustotal_key"],
                "details": f"Key: {ti_cfg['virustotal_key_preview'] or 'Not configured'} · Checks IP/Domain/URL/File Hashes, passive DNS, signers & CVEs",
                "last_sync": ti_cfg.get("updated_at") or now,
            },
            {
                "id": "urlscan-io",
                "name": "URLscan.io (Active Scan, History & Web Sec Headers)",
                "category": "Threat Intel",
                "status": "connected" if ti_cfg["has_urlscan_key"] else "public_search_only",
                "configured": ti_cfg["has_urlscan_key"],
                "details": f"Key: {ti_cfg['urlscan_key_preview'] or 'Public search'} · Historical captures, screenshots, TLS & CSP/HSTS checks",
                "last_sync": ti_cfg.get("updated_at") or now,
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
def get_reports(
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> dict[str, Any]:
    dash = get_dashboard(tenant_id=tenant_id, current_user=current_user)
    k = dash["kpis"]
    return {
        "generated_at": utc_now(),
        "tenant_id": dash["tenant_id"],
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
            {"analyst": current_user.display_name, "incidents_handled": k["contained_incidents"], "avg_mttr_min": k["mttr_minutes"], "role": current_user.role},
            {"analyst": "SentinelAI Autonomous Triage", "incidents_handled": k["total_alerts"], "avg_mttr_min": k["mttd_minutes"], "role": "ml+rag"},
        ],
    }


@app.get("/api/reports/export")
def export_reports_csv(
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_viewer),
) -> Response:
    alerts = get_alerts(tenant_id=tenant_id, limit=500, current_user=current_user)
    lines = ["alert_id,timestamp,severity,risk_score,ml_score,source,src_ip,hostname,rule_name,status,title"]
    for a in alerts:
        cells = [
            safe_csv_cell(a["id"]),
            safe_csv_cell(a["created_at"]),
            safe_csv_cell(a["severity"]),
            str(a["risk_score"]),
            str(a["ml_anomaly_score"]),
            safe_csv_cell(a["source"]),
            safe_csv_cell(a["src_ip"]),
            safe_csv_cell(a["hostname"]),
            safe_csv_cell(a["rule_name"]),
            safe_csv_cell(a["status"]),
            safe_csv_cell(a["title"]),
        ]
        lines.append(",".join(cells))
    csv_body = "\n".join(lines)
    with get_conn() as conn:
        record_audit(conn, current_user.email, "CSV_REPORT_EXPORTED", tenant_id or current_user.tenant_id, f"rows={len(alerts)}", tenant_id=current_user.tenant_id)
    return Response(
        content=csv_body,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelai-soc-report.csv"},
    )


@app.get("/api/playbooks")
def get_playbooks(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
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
def run_playbook(
    req: PlaybookRunRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    with get_conn() as conn:
        if req.incident_id:
            inc = conn.execute("SELECT tenant_id FROM incidents WHERE id = ?", (req.incident_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            auth.enforce_tenant(current_user, inc["tenant_id"])
        try:
            return soar.execute_playbook(
                conn=conn,
                playbook_id=req.playbook_id,
                incident_id=req.incident_id,
                alert_id=req.alert_id,
                mode=req.mode,
                target_override=req.target_override,
                approved_by=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/playbooks/{playbook_id}/approve")
def approve_and_execute_playbook(
    playbook_id: str,
    req: PlaybookApproveRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    with get_conn() as conn:
        inc = conn.execute("SELECT tenant_id FROM incidents WHERE id = ?", (req.incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        auth.enforce_tenant(current_user, inc["tenant_id"])
        try:
            record_audit(
                conn,
                current_user.email,
                "HUMAN_PLAYBOOK_APPROVED",
                req.incident_id,
                f"Approved {playbook_id}" + (f" ({req.note})" if req.note else ""),
                tenant_id=inc["tenant_id"],
            )
            return soar.execute_playbook(
                conn=conn,
                playbook_id=playbook_id,
                incident_id=req.incident_id,
                mode="simulate_live",
                approved_by=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.patch("/api/playbooks/{playbook_id}")
def toggle_playbook(
    playbook_id: str,
    req: PlaybookToggleRequest,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Playbook not found")
        enabled = int(req.enabled) if req.enabled is not None else row["enabled"]
        auto_exec = int(req.auto_execute) if req.auto_execute is not None else row["auto_execute"]
        conn.execute("UPDATE playbooks SET enabled = ?, auto_execute = ? WHERE id = ?", (enabled, auto_exec, playbook_id))
        record_audit(conn, current_user.email, "PLAYBOOK_UPDATED", playbook_id, f"enabled={enabled}, auto_execute={auto_exec}")
        return {"id": playbook_id, "enabled": bool(enabled), "auto_execute": bool(auto_exec)}


@app.get("/api/soar/integrations")
def list_soar_adapters(current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        return soar.list_soar_integrations(conn, tenant_id=scoped_tenant)


@app.put("/api/soar/integrations")
def save_soar_adapter(
    req: SOARIntegrationRequest,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            return soar.upsert_soar_integration(
                conn=conn,
                kind=req.kind,
                name=req.name,
                webhook_url=req.webhook_url,
                tenant_id=scoped_tenant,
                auth_token=req.auth_token,
                enabled=req.enabled,
                actor=current_user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/scenarios")
def get_scenarios(_current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
    return scenarios.list_scenarios()


@app.post("/api/scenarios/run")
def run_scenario(
    req: ScenarioRunRequest,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            res = scenarios.replay_scenario(
                conn=conn,
                scenario_id=req.scenario_id,
                stage_index=req.stage_index,
                auto_soar=req.auto_soar,
                tenant_id=scoped_tenant,
            )
            record_audit(conn, current_user.email, "SCENARIO_REPLAYED", req.scenario_id, f"tenant={scoped_tenant}", tenant_id=scoped_tenant)
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/splunk/config")
def get_splunk_settings(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return splunk_connector.get_splunk_config(conn)


@app.put("/api/splunk/config")
def put_splunk_settings(
    req: SplunkConfigUpdate,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            res = splunk_connector.update_splunk_config(
                conn=conn,
                mode=req.mode,
                base_url=req.base_url,
                default_index=req.default_index,
                spl_query=req.spl_query,
                verify_ssl=req.verify_ssl,
                api_token=req.api_token,
            )
            record_audit(conn, current_user.email, "SPLUNK_CONFIG_SAVED", req.base_url, f"mode={req.mode}")
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/splunk/pull")
def pull_splunk_alerts(
    req: SplunkPullRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            return splunk_connector.pull_and_ingest_splunk(
                conn=conn,
                spl_query=req.spl_query,
                limit=req.limit,
                tenant_id=scoped_tenant,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/splunk/test")
def test_splunk_integration(_current_user: auth.UserContext = Depends(require_engineer)) -> dict[str, Any]:
    with get_conn() as conn:
        return splunk_connector.test_splunk_connection(conn)


@app.post("/api/collectors/splunk")
def receive_splunk_webhook(
    request: Request,
    payload: dict[str, Any] = Body(...),
    tenant_id: Annotated[str, Query()] = "",
) -> dict[str, Any]:
    """Receive authenticated real-time Splunk Alert Action webhooks or HEC event JSON."""
    tok_tenant, actor = _resolve_collector_auth(request, required_scope="splunk")
    if tenant_id and tok_tenant != "all" and tenant_id != tok_tenant:
        raise HTTPException(status_code=403, detail="Cross-tenant webhook ingestion is forbidden for this collector token.")
    effective_tenant = tenant_id or tok_tenant or "acme-corp"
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
            tenant_id=effective_tenant,
        )
        record_audit(conn, actor, "SPLUNK_WEBHOOK_INGESTED", res["alert_id"], f"source={src}", tenant_id=effective_tenant)
        return res


@app.get("/api/sentinel/config")
def get_sentinel_settings(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return sentinel_connector.get_sentinel_config(conn)


@app.put("/api/sentinel/config")
def put_sentinel_settings(
    req: SentinelConfigUpdate,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            res = sentinel_connector.update_sentinel_config(
                conn=conn,
                mode=req.mode,
                azure_tenant_id=req.azure_tenant_id,
                client_id=req.client_id,
                workspace_id=req.workspace_id,
                kql_query=req.kql_query,
                client_secret=req.client_secret,
            )
            record_audit(conn, current_user.email, "SENTINEL_CONFIG_SAVED", req.workspace_id or "sentinel", f"mode={req.mode}")
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/sentinel/pull")
def pull_sentinel_alerts(
    req: SentinelPullRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    scoped_tenant = auth.enforce_tenant(current_user, req.tenant_id) or "acme-corp"
    with get_conn() as conn:
        try:
            return sentinel_connector.pull_and_ingest_sentinel(
                conn=conn,
                kql_query=req.kql_query,
                limit=req.limit,
                tenant_id=scoped_tenant,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/sentinel/test")
def test_sentinel_integration(_current_user: auth.UserContext = Depends(require_engineer)) -> dict[str, Any]:
    with get_conn() as conn:
        return sentinel_connector.test_sentinel_connection(conn)


@app.post("/api/collectors/sentinel")
def receive_sentinel_webhook(
    request: Request,
    payload: dict[str, Any] = Body(...),
    tenant_id: Annotated[str, Query()] = "",
) -> dict[str, Any]:
    """Receive authenticated Microsoft Sentinel Automation Rule / Logic App webhooks."""
    tok_tenant, actor = _resolve_collector_auth(request, required_scope="sentinel")
    with get_conn() as conn:
        res = sentinel_connector.ingest_sentinel_webhook(conn, payload, tenant_id=tok_tenant)
        record_audit(conn, actor, "SENTINEL_WEBHOOK_INGESTED", res["alert_id"], f"tenant={tok_tenant}", tenant_id=tok_tenant)
        return res


@app.post("/api/collectors/endpoint")
def receive_endpoint_telemetry(
    request: Request,
    batch: EndpointTelemetryBatch,
) -> dict[str, Any]:
    """Ingest authenticated real-world logs streamed from Windows/Linux/macOS/Mobile endpoint collectors."""
    tok_tenant, actor = _resolve_collector_auth(request, required_scope="endpoint")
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
            (agent_id, batch.hostname, batch.os_type, batch.ip_address, batch.agent_version, tok_tenant, new_cnt, cur_status, now, new_cnt, cur_status),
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
                tenant_id=tok_tenant,
            )
            ingested.append(res)
            if res.get("incident_id"):
                incident_ids.add(res["incident_id"])

        record_audit(
            conn,
            actor,
            "ENDPOINT_BATCH_INGESTED",
            batch.hostname,
            f"os={batch.os_type}, events={len(batch.events)}, alerts={len(ingested)}",
            tenant_id=tok_tenant,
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
def list_endpoint_agents(current_user: auth.UserContext = Depends(require_viewer)) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        if scoped_tenant:
            rows = conn.execute("SELECT * FROM endpoint_agents WHERE tenant_id = ? ORDER BY last_seen DESC", (scoped_tenant,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM endpoint_agents ORDER BY last_seen DESC").fetchall()
        return [dict(r) for r in rows]


@app.post("/api/collectors/agents/{agent_id}/action")
def manage_endpoint_agent(
    agent_id: str,
    req: AgentActionRequest,
    current_user: auth.UserContext = Depends(require_analyst),
) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint agent not found")
        auth.enforce_tenant(current_user, row["tenant_id"])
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
            (host_key, row["hostname"], new_status, json.dumps({"category": "endpoint", "origin": "endpoint", "agent_id": agent_id}), now),
        )
        record_audit(conn, current_user.email, f"DEVICE_{req.action.upper()}", agent_id, f"host={row['hostname']} status={new_status}", tenant_id=row["tenant_id"])
        return {"agent_id": agent_id, "hostname": row["hostname"], "status": new_status, "action": req.action, "updated_at": now}


@app.delete("/api/collectors/agents/{agent_id}")
def delete_endpoint_agent(
    agent_id: str,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM endpoint_agents WHERE agent_id = ?", (agent_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint agent not found")
        auth.enforce_tenant(current_user, row["tenant_id"])
        conn.execute("DELETE FROM endpoint_agents WHERE agent_id = ?", (agent_id,))
        conn.execute("DELETE FROM entity_states WHERE entity_key = ?", (f"host:{row['hostname']}",))
        record_audit(conn, current_user.email, "DEVICE_REMOVED", agent_id, f"host={row['hostname']}", tenant_id=row["tenant_id"])
        return {"status": "deleted", "agent_id": agent_id, "hostname": row["hostname"]}


@app.get("/api/collectors/scripts/{kind}")
def get_collector_script(kind: str, _current_user: auth.UserContext = Depends(require_viewer)) -> PlainTextResponse:
    collectors_dir = Path(__file__).resolve().parent.parent / "collectors"
    script_map = {
        "windows": collectors_dir / "windows_endpoint_collector.ps1",
        "linux": collectors_dir / "linux_endpoint_collector.py",
        "mobile": collectors_dir / "mobile_endpoint_collector.py",
    }
    p = script_map.get(kind)
    if not p:
        raise HTTPException(status_code=404, detail="Unknown collector script kind (use windows, linux, or mobile)")
    if not p.exists():
        raise HTTPException(status_code=404, detail="Collector script file missing")
    return PlainTextResponse(p.read_text(encoding="utf-8"), media_type="text/plain")


@app.post("/api/system/purge-simulated")
def purge_simulated_data(current_user: auth.UserContext = Depends(require_engineer)) -> dict[str, Any]:
    with get_conn() as conn:
        stats = _purge_simulated_data(conn)
        record_audit(conn, current_user.email, "SIMULATED_DATA_PURGED", "system", json.dumps(stats))
        return {"status": "purged", **stats}


@app.post("/api/system/reset-demo")
def reset_demo(
    seed_default: bool = Query(default=False),
    tenant_id: Annotated[str, Query()] = "",
    current_user: auth.UserContext = Depends(require_admin),
) -> dict[str, Any]:
    if is_production_env() and os.environ.get("ALLOW_DEMO_RESET", "").strip() != "1":
        raise HTTPException(status_code=403, detail="Demo reset endpoint is disabled in production.")
    with get_conn() as conn:
        if tenant_id:
            conn.execute("DELETE FROM incident_alerts WHERE incident_id IN (SELECT id FROM incidents WHERE tenant_id = ?)", (tenant_id,))
            conn.execute("DELETE FROM incidents WHERE tenant_id = ?", (tenant_id,))
            conn.execute("DELETE FROM alerts WHERE tenant_id = ?", (tenant_id,))
            target_scope = tenant_id
        else:
            conn.executescript(
                """
                DELETE FROM incident_alerts;
                DELETE FROM incidents;
                DELETE FROM alerts;
                DELETE FROM playbook_runs;
                DELETE FROM entity_states;
                UPDATE iocs SET hit_count = 0;
                """
            )
            target_scope = "all"
        if seed_default:
            scenarios.seed_initial_demo_scenario(conn)
        record_audit(conn, current_user.email, "DEMO_RESET", target_scope, f"seed_default={seed_default} (audit_logs preserved)")
        return {"status": "reset_complete", "seed_default": seed_default, "tenant_scope": target_scope}


@app.get("/api/settings/llm")
def get_llm_settings(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return ai_engine.get_llm_config(conn)


@app.put("/api/settings/llm")
def put_llm_settings(
    req: LLMConfigUpdate,
    current_user: auth.UserContext = Depends(require_engineer),
) -> dict[str, Any]:
    with get_conn() as conn:
        try:
            res = ai_engine.update_llm_config(
                conn=conn,
                provider=req.provider,
                model=req.model,
                endpoint_url=req.endpoint_url,
                api_key=req.api_key,
            )
            record_audit(conn, current_user.email, "LLM_CONFIG_SAVED", req.provider, f"model={res.get('model')}")
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/settings/llm/test")
def test_llm_integration(current_user: auth.UserContext = Depends(require_engineer)) -> dict[str, Any]:
    with get_conn() as conn:
        res = ai_engine.test_llm_connection(conn)
        record_audit(conn, current_user.email, "LLM_CONNECTION_TESTED", res.get("provider", "llm"), f"ok={res.get('ok')}")
        return res


@app.get("/api/audit")
def get_audit_logs(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    current_user: auth.UserContext = Depends(require_viewer),
) -> list[dict[str, Any]]:
    scoped_tenant = auth.enforce_tenant(current_user, "")
    with get_conn() as conn:
        if scoped_tenant:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE tenant_id IN (?, 'all') ORDER BY timestamp DESC LIMIT ?",
                (scoped_tenant, limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


@app.get("/api/audit/verify")
def verify_audit_integrity(_current_user: auth.UserContext = Depends(require_viewer)) -> dict[str, Any]:
    with get_conn() as conn:
        return verify_audit_chain(conn)
