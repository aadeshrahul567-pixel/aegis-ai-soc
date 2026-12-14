from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

from app import auth, db, main, security
from app.engine import ai_engine, soar, threat_intel
from app.models import AIChatRequest, LogIngestRequest, LoginRequest, PlaybookApproveRequest


def _configure_temp_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db_file = tmp_path / "e2e_soc.db"
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("AEGIS_SKIP_DEMO_SEED", "1")
    monkeypatch.setenv("SENTINEL_ADMIN_EMAIL", "admin@e2e.local")
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "E2E!StrongAdmin#2026")
    monkeypatch.setenv("SENTINEL_MASTER_KEY", "e2e-master-secret-key-at-least-32-chars")
    monkeypatch.setenv("SENTINEL_COLLECTOR_TOKEN", "stl_e2e_collector_token_123456")
    main.RATE_LIMITER.reset()
    main.bootstrap_platform()


def _make_req(
    method: str = "GET",
    path: str = "/api/dashboard",
    headers: list[tuple[bytes, bytes]] | None = None,
    cookies: dict[str, str] | None = None,
    client: tuple[str, int] = ("127.0.0.1", 50000),
) -> Request:
    hdrs = list(headers or [])
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        hdrs.append((b"cookie", cookie_str.encode("utf-8")))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": hdrs,
        "query_string": b"",
        "client": client,
        "scheme": "http",
    }
    return Request(scope)


def test_http_middleware_auth_csrf_kpi_deltas_and_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_temp_env(monkeypatch, tmp_path)

    # 1. Security middleware: headers, 413 payload limit, 429 rate limit
    def _run_coro(coro: Any) -> Any:
        try:
            while True:
                coro.send(None)
        except StopIteration as stop:
            return stop.value

    async def check_middleware() -> None:
        async def ok_next(_req: Request) -> JSONResponse:
            return JSONResponse({"status": "ok"})

        res = await main.security_and_rate_limit_middleware(_make_req("GET", "/api/health"), ok_next)
        assert res.status_code == 200
        assert res.headers.get("x-content-type-options") == "nosniff"
        assert res.headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in res.headers.get("content-security-policy", "")
        assert res.headers.get("cache-control") == "no-store"

        big_req = _make_req("POST", "/api/ai/chat", headers=[(b"content-length", str(2 * 1024 * 1024 + 128).encode())])
        big_res = await main.security_and_rate_limit_middleware(big_req, ok_next)
        assert big_res.status_code == 413

        # Auth endpoint rate limited after 15 requests/min
        rl_statuses = []
        for _ in range(17):
            rl_res = await main.security_and_rate_limit_middleware(_make_req("POST", "/api/auth/login", client=("198.51.100.88", 1234)), ok_next)
            rl_statuses.append(rl_res.status_code)
        assert 429 in rl_statuses

    _run_coro(check_middleware())

    # 2. Full login -> cookie + CSRF roundtrip -> logout revocation
    login_resp = JSONResponse({})
    login_out = main.login_account(
        LoginRequest(email="admin@e2e.local", password="E2E!StrongAdmin#2026"),
        request=_make_req("POST", "/api/auth/login"),
        response=login_resp,
    )
    set_cookie = login_resp.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie or "SameSite=Lax" in set_cookie
    sess_val = set_cookie.split("sentinel_session=", 1)[1].split(";", 1)[0]
    csrf_token = login_out["csrf_token"]

    # Unauthenticated / missing CSRF rejected
    with pytest.raises(HTTPException) as exc_unauth:
        main.get_current_user(_make_req("GET", "/api/dashboard"))
    assert exc_unauth.value.status_code == 401

    with pytest.raises(HTTPException) as exc_nocsrf:
        main.get_current_user(_make_req("POST", "/api/events", cookies={"sentinel_session": sess_val}))
    assert exc_nocsrf.value.status_code == 403

    admin_user = main.get_current_user(
        _make_req(
            "POST",
            "/api/events",
            headers=[(b"x-csrf-token", csrf_token.encode())],
            cookies={"sentinel_session": sess_val},
        )
    )

    # 3. Event ingestion + containment -> real MTTD/MTTR delta calculation (not hardcoded 14 min!)
    ing = main.ingest_log(
        LogIngestRequest(
            source="okta",
            raw_log={"user": "elena@acme-corp.io", "failed_attempts": 30, "src_ip": "185.220.101.47"},
            auto_correlate=True,
        ),
        current_user=admin_user,
    )
    inc_id = ing["incident_id"]
    main.approve_and_execute_playbook(
        "PB-IDENTITY-LOCKDOWN",
        PlaybookApproveRequest(incident_id=inc_id, approved_by="admin@e2e.local"),
        current_user=admin_user,
    )
    dash = main.get_dashboard(current_user=admin_user)
    assert dash["kpis"]["contained_incidents"] >= 1
    assert dash["kpis"]["mttr_minutes"] < 5.0  # Elapsed time delta, NOT hardcoded 14!

    # 4. Cross-tenant Splunk webhook query mismatch rejected (403)
    with db.get_conn() as conn:
        tok_res = auth.create_collector_token(conn, "Scoped Splunk", "tenant-alpha", "splunk", "admin")
    with pytest.raises(HTTPException) as exc_wh:
        main.receive_splunk_webhook(
            request=_make_req("POST", "/api/collectors/splunk", headers=[(b"x-collector-token", tok_res["token"].encode())]),
            payload={"result": {"EventCode": 4625, "host": "H1"}},
            tenant_id="tenant-beta",
        )
    assert exc_wh.value.status_code == 403

    # 5. Concurrent multi-thread ingestion + AI chat + dashboard reads under SQLite WAL
    def worker(idx: int) -> str:
        res = main.ingest_log(
            LogIngestRequest(
                source="crowdstrike",
                raw_log={"host": f"CONC-{idx}", "EventCode": 4688, "CommandLine": "whoami"},
            ),
            current_user=admin_user,
        )
        main.ai_chat(AIChatRequest(question="Summarize queue"), current_user=admin_user)
        return res["alert_id"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        alert_ids = list(pool.map(worker, range(6)))
    assert len(alert_ids) == 6

    # 6. Logout revokes session
    logout_resp = JSONResponse({})
    main.logout_account(
        request=_make_req(
            "POST",
            "/api/auth/logout",
            headers=[(b"x-csrf-token", csrf_token.encode())],
            cookies={"sentinel_session": sess_val},
        ),
        response=logout_resp,
        current_user=admin_user,
    )
    with pytest.raises(HTTPException) as exc_revoked:
        main.get_current_user(_make_req("GET", "/api/dashboard", cookies={"sentinel_session": sess_val}))
    assert exc_revoked.value.status_code == 401


def test_production_fail_closed_demo_reset_guard_rate_limiter_and_ip_spoofing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_ENV", "production")
    monkeypatch.delenv("SENTINEL_MASTER_KEY", raising=False)
    monkeypatch.delenv("ALLOW_EPHEMERAL_MASTER_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SENTINEL_MASTER_KEY"):
        security.validate_production_config()

    _configure_temp_env(monkeypatch, tmp_path)
    monkeypatch.setenv("SENTINEL_ENV", "production")
    monkeypatch.delenv("ALLOW_DEMO_RESET", raising=False)
    admin = auth.UserContext(id="U1", email="admin@e2e.local", display_name="Admin", role="admin", tenant_id="all", mfa_enabled=False)
    with pytest.raises(HTTPException) as exc_reset:
        main.reset_demo(seed_default=False, current_user=admin)
    assert exc_reset.value.status_code == 403

    # Bounded rate limiter key eviction under IP flood
    limiter = security.SlidingWindowRateLimiter(max_keys=100)
    for idx in range(350):
        limiter.allow(f"198.51.100.{idx % 250}:{idx}", limit=5, window_seconds=60)
    assert limiter.key_count() <= 100

    # Untrusted public peer (8.8.8.8) cannot spoof X-Forwarded-For unless explicitly trusted
    monkeypatch.delenv("TRUST_PROXY_HEADERS", raising=False)
    assert security.resolve_client_ip("8.8.8.8", "10.0.0.1") == "8.8.8.8"
    assert security.resolve_client_ip("10.0.0.2", "8.8.8.8, 10.0.0.2") == "8.8.8.8"
    assert security.resolve_client_ip("10.0.0.2", "not-an-ip") == "10.0.0.2"


def test_postgres_dialect_sql_conversion_and_rls_adapter() -> None:
    sql = "SELECT * FROM alerts WHERE tenant_id = ? AND notes != '?' LIMIT ?"
    pg = db._sqlite_to_pg_sql(sql)
    assert pg == "SELECT * FROM alerts WHERE tenant_id = %s AND notes != '?' LIMIT %s"

    executed: list[tuple[str, Any]] = []

    class FakeCursor:
        rowcount = 1

        def __enter__(self) -> "FakeCursor":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def execute(self, q: str, p: Any = ()) -> None:
            executed.append((q, p))

        def fetchone(self) -> dict[str, Any]:
            return {"ok": 1}

        def fetchall(self) -> list[dict[str, Any]]:
            return [{"ok": 1}]

    class FakePgConn:
        def cursor(self) -> FakeCursor:
            return FakeCursor()

        def commit(self) -> None:
            pass

        def rollback(self) -> None:
            pass

        def close(self) -> None:
            pass

    adapter = db.PostgresConnectionAdapter(FakePgConn(), tenant_scope="tenant-x")
    assert executed[0][0] == "SELECT set_config('app.current_tenant', %s, true)"
    assert executed[0][1] == ("tenant-x",)
    row = adapter.execute("SELECT 1 WHERE id = ?", ("abc",)).fetchone()
    assert row == {"ok": 1}
    assert executed[1][0] == "SELECT 1 WHERE id = %s"


def test_mocked_live_ti_soar_webhook_and_remote_llm_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_temp_env(monkeypatch, tmp_path)

    # 1. Mocked AbuseIPDB live enrichment + DB cache verification
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    calls = {"ti": 0}

    class MockTIResponse:
        status_code = 200

        def raise_for_status(self) -> None:
            pass

        def json(self) -> dict[str, Any]:
            return {
                "data": {
                    "abuseConfidenceScore": 91,
                    "countryCode": "NL",
                    "isp": "BadHost AS",
                    "usageType": "Data Center",
                    "isTor": True,
                    "totalReports": 42,
                }
            }

    class MockHttpxClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "MockHttpxClient":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def get(self, url: str, **kwargs: Any) -> MockTIResponse:
            calls["ti"] += 1
            return MockTIResponse()

        def post(self, url: str, **kwargs: Any) -> Any:
            raise AssertionError(f"Unexpected post to {url}")

    monkeypatch.setattr(threat_intel.httpx, "Client", MockHttpxClient)
    monkeypatch.setattr(threat_intel, "validate_outbound_url", lambda u, **kw: u)

    with db.get_conn() as conn:
        first = threat_intel.enrich_indicators(conn, "45.33.32.156")
        second = threat_intel.enrich_indicators(conn, "45.33.32.156")
    assert calls["ti"] == 1
    assert first["results"][0]["enrichment_source"] == "live:abuseipdb"
    assert first["results"][0]["verdict"] == "malicious"
    assert second["results"][0]["enrichment_source"] == "cached:abuseipdb"

    # 2. Mocked live SOAR webhook execution
    dispatched: list[dict[str, Any]] = []

    class MockSoarResp:
        status_code = 202

        def raise_for_status(self) -> None:
            pass

    class MockSoarClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "MockSoarClient":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def post(self, url: str, **kwargs: Any) -> MockSoarResp:
            dispatched.append({"url": url, "json": kwargs.get("json")})
            return MockSoarResp()

    monkeypatch.setattr(soar.httpx, "Client", MockSoarClient)
    monkeypatch.setattr(soar, "validate_outbound_url", lambda u, **kw: u)
    with db.get_conn() as conn:
        soar.upsert_soar_integration(
            conn,
            kind="generic_webhook",
            name="Prod Firewall Webhook",
            webhook_url="https://soar.example.com/contain",
            tenant_id="acme-corp",
            auth_token="wh_secret_12345",
        )
        run = soar.execute_playbook(
            conn,
            playbook_id="PB-IDENTITY-LOCKDOWN",
            mode="live",
            target_override={"user": ["alice@acme-corp.io"], "ip": ["198.51.100.44"]},
            approved_by="admin@e2e.local",
        )
    assert run["status"] == "completed_live"
    assert len(dispatched) == 4
    assert all("LIVE DISPATCHED" in s["result"] for s in run["steps_log"])

    # 3. Remote LLM transient 503 retry -> succeeds on attempt 2
    llm_attempts = {"n": 0}

    class MockLLMClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "MockLLMClient":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def post(self, url: str, **kwargs: Any) -> Any:
            llm_attempts["n"] += 1

            class Resp:
                def __init__(self, code: int) -> None:
                    self.status_code = code

                def raise_for_status(self) -> None:
                    if self.status_code >= 400:
                        raise httpx.HTTPStatusError("err", request=httpx.Request("POST", url), response=httpx.Response(self.status_code))

                def json(self) -> dict[str, Any]:
                    return {
                        "choices": [{"message": {"content": "Verified incident analysis."}}],
                        "usage": {"prompt_tokens": 111, "completion_tokens": 22},
                    }

            return Resp(503 if llm_attempts["n"] == 1 else 200)

    monkeypatch.setattr(ai_engine.httpx, "Client", MockLLMClient)
    monkeypatch.setattr(ai_engine, "validate_outbound_url", lambda u, **kw: u)
    meta = ai_engine._call_remote_llm_with_meta(
        {"provider": "openai", "model": "gpt-4o-mini", "endpoint_url": "https://api.openai.com/v1/chat/completions", "api_key": "sk-test-key"},
        "sys",
        "user",
    )
    assert llm_attempts["n"] == 2
    assert meta["prompt_tokens"] == 111
    assert meta["completion_tokens"] == 22
