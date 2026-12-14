from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from app import auth, db, main
from app.engine import detector, vt_urlscan
from app.models import (
    FileIntegrityCheckRequest,
    IntelInvestigateRequest,
    TIProvidersConfigUpdate,
    URLScanSubmitRequest,
)

ADMIN_USER = auth.UserContext(
    id="USR-VT-ADMIN",
    email="admin@vt-test.local",
    display_name="VT Admin",
    role="admin",
    tenant_id="all",
    mfa_enabled=False,
    csrf_token="vt-csrf",
    auth_via="bearer",
)


def _init_test_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AEGIS_DB_PATH", str(tmp_path / "vt_urlscan.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("AEGIS_SKIP_DEMO_SEED", "1")
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "VT!StrongAdmin#2026")
    monkeypatch.setenv("SENTINEL_MASTER_KEY", "vt-urlscan-master-key-at-least-32-chars")
    main.bootstrap_platform()


def test_ti_provider_encrypted_storage_and_ui_presence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _init_test_env(monkeypatch, tmp_path)

    saved = main.save_ti_providers(
        TIProvidersConfigUpdate(
            virustotal_api_key="vt_secret_abcdef1234567890",
            urlscan_api_key="us_secret_xyz987654321",
        ),
        current_user=ADMIN_USER,
    )
    assert saved["has_virustotal_key"] is True
    assert saved["has_urlscan_key"] is True
    assert "abcdef" not in saved["virustotal_key_preview"]
    assert "xyz987" not in saved["urlscan_key_preview"]

    with db.get_conn() as conn:
        raw_row = conn.execute("SELECT virustotal_api_key_enc, urlscan_api_key_enc FROM ti_provider_config WHERE id = 1").fetchone()
    assert raw_row["virustotal_api_key_enc"].startswith("enc:v1:")
    assert raw_row["urlscan_api_key_enc"].startswith("enc:v1:")

    html = (Path(__file__).resolve().parent.parent / "app" / "static" / "index.html").read_text(encoding="utf-8")
    for elem_id in ("intel-deep-input", "intel-active-urlscan", "fim-file-picker", "int-vt-key", "int-urlscan-key"):
        assert elem_id in html


def test_virustotal_ip_history_cves_urlscan_and_ssrf_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _init_test_env(monkeypatch, tmp_path)
    main.save_ti_providers(
        TIProvidersConfigUpdate(virustotal_api_key="vt-live-test-key", urlscan_api_key="us-live-test-key"),
        current_user=ADMIN_USER,
    )

    # Seed an internal historical alert mentioning the suspect IP
    with db.get_conn() as conn:
        detector.analyze_and_ingest(
            conn,
            source="firewall",
            raw_log={"src_ip": "45.142.212.61", "dst_port": 4444, "host": "APP-01"},
            tenant_id="acme-corp",
        )

    class MockResp:
        def __init__(self, status_code: int, body: dict[str, Any]) -> None:
            self.status_code = status_code
            self._body = body

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self) -> dict[str, Any]:
            return self._body

    class MockClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "MockClient":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def get(self, url: str, **kwargs: Any) -> MockResp:
            if "virustotal.com/api/v3/ip_addresses/45.142.212.61/resolutions" in url:
                return MockResp(200, {"data": [{"attributes": {"host_name": "c2-node.example.xyz", "date": 1700000000}}]})
            if "virustotal.com/api/v3/ip_addresses/45.142.212.61/communicating_files" in url:
                return MockResp(200, {"data": [{"id": "a" * 64, "attributes": {"meaningful_name": "dropper.exe", "last_analysis_stats": {"malicious": 42}}}]})
            if "virustotal.com/api/v3/ip_addresses/45.142.212.61" in url:
                return MockResp(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {"malicious": 18, "suspicious": 2, "harmless": 50},
                                "reputation": -85,
                                "asn": 44477,
                                "as_owner": "Stark Industries",
                                "country": "NL",
                                "network": "45.142.212.0/24",
                                "tags": ["exploit-cve-2024-3094"],
                                "whois": "References CVE-2024-21413 campaign infrastructure",
                            }
                        }
                    },
                )
            if "urlscan.io/api/v1/search" in url:
                return MockResp(
                    200,
                    {
                        "total": 1,
                        "results": [
                            {
                                "task": {"uuid": "us-scan-001", "time": "2026-12-01T10:00:00Z", "url": "https://login-check.example.xyz"},
                                "page": {"domain": "login-check.example.xyz", "ip": "45.142.212.61", "asn": "AS44477", "tlsIssuer": "Let's Encrypt"},
                                "verdicts": {"overall": {"score": 85, "malicious": True}},
                            }
                        ],
                    },
                )
            if "urlscan.io/api/v1/result/us-live-123" in url:
                return MockResp(
                    200,
                    {
                        "task": {"uuid": "us-live-123", "time": "2026-12-10T10:00:00Z", "url": "https://phish.example.com"},
                        "page": {"url": "http://phish.example.com/login", "domain": "phish.example.com", "ip": "45.142.212.61", "tlsIssuer": "None"},
                        "verdicts": {"overall": {"score": 75, "malicious": True, "categories": ["phishing"]}},
                        "lists": {"ips": ["45.142.212.61"], "domains": ["phish.example.com"]},
                        "data": {"requests": [{"response": {"response": {"headers": {"server": "nginx"}}}}]},
                    },
                )
            return MockResp(404, {})

        def post(self, url: str, **kwargs: Any) -> MockResp:
            if "urlscan.io/api/v1/scan/" in url:
                return MockResp(200, {"uuid": "us-live-123", "api": "https://urlscan.io/api/v1/result/us-live-123/", "result": "https://urlscan.io/result/us-live-123/"})
            return MockResp(404, {})

    monkeypatch.setattr(vt_urlscan.httpx, "Client", MockClient)
    monkeypatch.setattr(vt_urlscan, "validate_outbound_url", lambda u, **kw: vt_urlscan.threat_intel.validate_outbound_url(u, allow_private=kw.get("allow_private", False), require_https_in_prod=False) if "127.0.0.1" in u or "169.254.169.254" in u else u)

    dossier = main.investigate_indicator_endpoint(
        IntelInvestigateRequest(indicator="45.142.212.61", tenant_id="acme-corp"),
        current_user=ADMIN_USER,
    )
    assert dossier["indicator_type"] == "ip"
    assert dossier["verdict"] == "malicious"
    assert dossier["risk_score"] >= 85
    assert dossier["virustotal"]["passive_dns_history"][0]["host_name"] == "c2-node.example.xyz"
    assert dossier["virustotal"]["communicating_malware_history"][0]["name"] == "dropper.exe"
    assert "CVE-2024-3094" in dossier["ai_assessment"]["vulnerabilities_detected"]
    assert "CVE-2024-21413" in dossier["ai_assessment"]["vulnerabilities_detected"]
    assert dossier["urlscan_history"]["recent_scans"][0]["uuid"] == "us-scan-001"
    assert len(dossier["history"]["internal_alerts"]) >= 1

    # Active URLscan checks web security header vulnerabilities
    scan = main.submit_urlscan_endpoint(
        URLScanSubmitRequest(url="https://phish.example.com", visibility="unlisted", tenant_id="acme-corp"),
        current_user=ADMIN_USER,
    )
    assert scan["uuid"] == "us-live-123"
    assert scan["verdict"] == "malicious"
    assert "Missing HSTS header" in scan["web_security_findings"]
    assert "Missing Content-Security-Policy (XSS risk)" in scan["web_security_findings"]

    # SSRF protection blocks internal metadata / loopback URLscan submission
    with pytest.raises(HTTPException) as exc_ssrf:
        main.submit_urlscan_endpoint(
            URLScanSubmitRequest(url="http://169.254.169.254/latest/meta-data", tenant_id="acme-corp"),
            current_user=ADMIN_USER,
        )
    assert exc_ssrf.value.status_code == 400


def test_file_integrity_baseline_vt_signature_and_tamper_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _init_test_env(monkeypatch, tmp_path)
    main.save_ti_providers(TIProvidersConfigUpdate(virustotal_api_key="vt-live-test-key"), current_user=ADMIN_USER)

    trusted_sha = "b" * 64
    tampered_sha = "c" * 64

    class MockVTFileClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "MockVTFileClient":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def get(self, url: str, **kwargs: Any) -> Any:
            class R:
                def __init__(self, code: int, body: dict[str, Any]) -> None:
                    self.status_code = code
                    self._body = body

                def raise_for_status(self) -> None:
                    pass

                def json(self) -> dict[str, Any]:
                    return self._body

            if trusted_sha in url:
                return R(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 65},
                                "meaningful_name": "agent_service.exe",
                                "signature_info": {"verified": "Signed", "signers": "SentinelAI Corp"},
                            }
                        }
                    },
                )
            return R(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 39, "suspicious": 1, "harmless": 20},
                            "meaningful_name": "agent_service.exe",
                            "signature_info": {"verified": "Unsigned"},
                            "tags": ["cve-2023-38831"],
                        }
                    }
                },
            )

    monkeypatch.setattr(vt_urlscan.httpx, "Client", MockVTFileClient)
    monkeypatch.setattr(vt_urlscan, "validate_outbound_url", lambda u, **kw: u)

    # 1. Register trusted file baseline
    reg = main.check_file_integrity_endpoint(
        FileIntegrityCheckRequest(file_name="agent_service.exe", sha256=trusted_sha, register_baseline=True, tenant_id="acme-corp"),
        current_user=ADMIN_USER,
    )
    assert reg["integrity_status"] == "BASELINE_REGISTERED"
    assert reg["virustotal"]["integrity_signature"]["verified"] == "Signed"

    # 2. Verify matching hash -> TRUSTED_MATCH
    ok_chk = main.check_file_integrity_endpoint(
        FileIntegrityCheckRequest(file_name="agent_service.exe", sha256=trusted_sha, tenant_id="acme-corp"),
        current_user=ADMIN_USER,
    )
    assert ok_chk["integrity_status"] == "TRUSTED_MATCH"
    assert ok_chk["tamper_alert"] is None

    # 3. Verify tampered hash -> raises automated tamper alert in SOC + flags VT malicious
    bad_chk = main.check_file_integrity_endpoint(
        FileIntegrityCheckRequest(file_name="agent_service.exe", sha256=tampered_sha, tenant_id="acme-corp"),
        current_user=ADMIN_USER,
    )
    assert "TAMPERED_MISMATCH" in bad_chk["integrity_status"]
    assert "MALICIOUS" in bad_chk["integrity_status"]
    assert bad_chk["tamper_alert"] is not None
    assert bad_chk["tamper_alert"]["alert_id"].startswith("ALT-")

    # 4. Indicator timeline records history
    hist = main.get_indicator_history_endpoint(indicator=tampered_sha, tenant_id="acme-corp", current_user=ADMIN_USER)
    assert len(hist["investigation_timeline"]) >= 1
