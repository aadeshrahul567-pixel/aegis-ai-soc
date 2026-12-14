from __future__ import annotations

import base64
import json
import os
import re
import uuid
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from app.db import json_loads, record_audit, utc_now
from app.engine import detector, threat_intel
from app.security import decrypt_secret, encrypt_secret, mask_secret, safe_error_message, validate_outbound_url

_IPV4_EXACT_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$")
_HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_URL_EXACT_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def get_ti_provider_config(conn: Any, include_secrets: bool = False) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM ti_provider_config WHERE id = 1").fetchone()
    vt_key = (decrypt_secret(row["virustotal_api_key_enc"]) if row else "") or os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    us_key = (decrypt_secret(row["urlscan_api_key_enc"]) if row else "") or os.environ.get("URLSCAN_API_KEY", "").strip()
    ab_key = (decrypt_secret(row["abuseipdb_api_key_enc"]) if row else "") or os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    otx_key = (decrypt_secret(row["otx_api_key_enc"]) if row else "") or os.environ.get("OTX_API_KEY", "").strip()

    out: dict[str, Any] = {
        "has_virustotal_key": bool(vt_key),
        "virustotal_key_preview": mask_secret(vt_key),
        "has_urlscan_key": bool(us_key),
        "urlscan_key_preview": mask_secret(us_key),
        "has_abuseipdb_key": bool(ab_key),
        "abuseipdb_key_preview": mask_secret(ab_key),
        "has_otx_key": bool(otx_key),
        "otx_key_preview": mask_secret(otx_key),
        "updated_at": row["updated_at"] if row else "",
    }
    if include_secrets:
        out["virustotal_api_key"] = vt_key
        out["urlscan_api_key"] = us_key
        out["abuseipdb_api_key"] = ab_key
        out["otx_api_key"] = otx_key
    return out


def update_ti_provider_config(
    conn: Any,
    virustotal_api_key: str | None = None,
    urlscan_api_key: str | None = None,
    abuseipdb_api_key: str | None = None,
    otx_api_key: str | None = None,
    actor: str = "Security Engineer",
) -> dict[str, Any]:
    cur = get_ti_provider_config(conn, include_secrets=True)
    vt_val = virustotal_api_key.strip() if (virustotal_api_key is not None and virustotal_api_key.strip() != "") else cur["virustotal_api_key"]
    us_val = urlscan_api_key.strip() if (urlscan_api_key is not None and urlscan_api_key.strip() != "") else cur["urlscan_api_key"]
    ab_val = abuseipdb_api_key.strip() if (abuseipdb_api_key is not None and abuseipdb_api_key.strip() != "") else cur["abuseipdb_api_key"]
    otx_val = otx_api_key.strip() if (otx_api_key is not None and otx_api_key.strip() != "") else cur["otx_api_key"]
    now = utc_now()

    conn.execute(
        """
        INSERT INTO ti_provider_config (id, virustotal_api_key_enc, urlscan_api_key_enc, abuseipdb_api_key_enc, otx_api_key_enc, updated_at)
        VALUES (1, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            virustotal_api_key_enc = excluded.virustotal_api_key_enc,
            urlscan_api_key_enc = excluded.urlscan_api_key_enc,
            abuseipdb_api_key_enc = excluded.abuseipdb_api_key_enc,
            otx_api_key_enc = excluded.otx_api_key_enc,
            updated_at = excluded.updated_at
        """,
        (encrypt_secret(vt_val), encrypt_secret(us_val), encrypt_secret(ab_val), encrypt_secret(otx_val), now),
    )
    record_audit(conn, actor, "TI_PROVIDERS_UPDATED", "ti_provider_config", "Updated encrypted VirusTotal / URLscan / TI API keys")
    return get_ti_provider_config(conn, include_secrets=False)


def test_ti_provider(conn: Any, provider: str) -> dict[str, Any]:
    cfg = get_ti_provider_config(conn, include_secrets=True)
    try:
        with httpx.Client(timeout=8.0) as client:
            if provider == "virustotal":
                key = cfg["virustotal_api_key"]
                if not key:
                    return {"ok": False, "provider": "virustotal", "error": "VirusTotal API key not configured."}
                url = validate_outbound_url("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", allow_private=False)
                resp = client.get(url, headers={"x-apikey": key})
                resp.raise_for_status()
                return {"ok": True, "provider": "virustotal", "message": "Connected cleanly to VirusTotal API v3."}
            if provider == "urlscan":
                key = cfg["urlscan_api_key"]
                url = validate_outbound_url("https://urlscan.io/api/v1/search/?q=domain:example.com&size=1", allow_private=False)
                headers = {"API-Key": key} if key else {}
                resp = client.get(url, headers=headers)
                resp.raise_for_status()
                return {
                    "ok": True,
                    "provider": "urlscan",
                    "message": "Connected to URLscan.io v1 API" + (" (authenticated key active)." if key else " (public search mode; add API key for private/active scans)."),
                }
    except Exception as exc:
        return {"ok": False, "provider": provider, "error": safe_error_message(exc)}
    return {"ok": False, "provider": provider, "error": f"Unsupported TI provider: {provider}"}


def detect_indicator_type(indicator: str, hint: str = "auto") -> str:
    val = (indicator or "").strip()
    if hint in ("ip", "domain", "url", "hash", "file"):
        return "hash" if hint == "file" else hint
    if _IPV4_EXACT_RE.match(val):
        return "ip"
    if _HASH_RE.match(val):
        return "hash"
    if _URL_EXACT_RE.match(val):
        return "url"
    if _CVE_RE.match(val):
        return "cve"
    return "domain"


def _extract_cves(obj: Any) -> list[str]:
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return sorted({c.upper() for c in _CVE_RE.findall(text)})


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def query_virustotal_deep(conn: Any, indicator: str, ind_type: str) -> dict[str, Any]:
    """Deep VirusTotal v3 lookup checking reputation, history/passive DNS, file integrity, and CVEs."""
    cfg = get_ti_provider_config(conn, include_secrets=True)
    vt_key = cfg["virustotal_api_key"]
    if not vt_key:
        return {
            "configured": False,
            "mode": "unconfigured",
            "verdict": "unknown",
            "note": "Add a VirusTotal API key in Integrations to enable live VT reputation, passive DNS history, and signed file integrity checks.",
        }

    if ind_type == "ip" and not threat_intel._is_public_ip(indicator):
        return {
            "configured": True,
            "mode": "skipped_private_ip",
            "verdict": "internal",
            "note": "Private/RFC1918 IP skipped from external VirusTotal lookup.",
        }

    headers = {"x-apikey": vt_key, "Accept": "application/json"}
    try:
        with httpx.Client(timeout=10.0) as client:
            if ind_type == "ip":
                base = validate_outbound_url(f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}", allow_private=False)
                resp = client.get(base, headers=headers)
                resp.raise_for_status()
                data = resp.json().get("data", {})
                attrs = data.get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})

                resolutions = []
                comm_files = []
                try:
                    r_url = validate_outbound_url(f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}/resolutions?limit=5", allow_private=False)
                    r_resp = client.get(r_url, headers=headers)
                    if r_resp.status_code == 200:
                        for item in r_resp.json().get("data", [])[:5]:
                            ra = item.get("attributes", {})
                            resolutions.append({"host_name": ra.get("host_name", ""), "date": ra.get("date")})
                except Exception:
                    pass
                try:
                    f_url = validate_outbound_url(f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}/communicating_files?limit=5", allow_private=False)
                    f_resp = client.get(f_url, headers=headers)
                    if f_resp.status_code == 200:
                        for item in f_resp.json().get("data", [])[:5]:
                            fa = item.get("attributes", {})
                            comm_files.append({
                                "sha256": item.get("id", ""),
                                "name": (fa.get("names") or [fa.get("meaningful_name", "")])[0] if (fa.get("names") or fa.get("meaningful_name")) else "",
                                "malicious": int((fa.get("last_analysis_stats") or {}).get("malicious", 0) or 0),
                            })
                except Exception:
                    pass

                mal = int(stats.get("malicious", 0) or 0)
                susp = int(stats.get("suspicious", 0) or 0)
                return {
                    "configured": True,
                    "mode": "live",
                    "vt_link": f"https://www.virustotal.com/gui/ip-address/{indicator}",
                    "verdict": "malicious" if mal >= 3 else ("suspicious" if mal > 0 or susp > 1 else "clean"),
                    "stats": stats,
                    "reputation": attrs.get("reputation", 0),
                    "asn": attrs.get("asn"),
                    "as_owner": attrs.get("as_owner", ""),
                    "country": attrs.get("country", ""),
                    "network": attrs.get("network", ""),
                    "tags": attrs.get("tags", []),
                    "vulnerabilities": _extract_cves(attrs),
                    "passive_dns_history": resolutions,
                    "communicating_malware_history": comm_files,
                    "last_analysis_date": attrs.get("last_analysis_date"),
                }

            if ind_type == "hash":
                base = validate_outbound_url(f"https://www.virustotal.com/api/v3/files/{indicator}", allow_private=False)
                resp = client.get(base, headers=headers)
                if resp.status_code == 404:
                    return {
                        "configured": True,
                        "mode": "live_not_found",
                        "verdict": "unknown",
                        "note": "File hash not observed in VirusTotal dataset (verify against local baseline or submit suspect file).",
                    }
                resp.raise_for_status()
                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                sig_info = attrs.get("signature_info", {}) or {}
                mal = int(stats.get("malicious", 0) or 0)
                susp = int(stats.get("suspicious", 0) or 0)
                cves = _extract_cves(attrs)
                return {
                    "configured": True,
                    "mode": "live",
                    "vt_link": f"https://www.virustotal.com/gui/file/{indicator}",
                    "verdict": "malicious" if mal >= 3 else ("suspicious" if mal > 0 or susp > 1 else "clean"),
                    "stats": stats,
                    "meaningful_name": attrs.get("meaningful_name", ""),
                    "names": (attrs.get("names") or [])[:8],
                    "type_description": attrs.get("type_description", ""),
                    "size": attrs.get("size", 0),
                    "hashes": {
                        "sha256": attrs.get("sha256", indicator),
                        "sha1": attrs.get("sha1", ""),
                        "md5": attrs.get("md5", ""),
                        "ssdeep": attrs.get("ssdeep", ""),
                        "tlsh": attrs.get("tlsh", ""),
                    },
                    "integrity_signature": {
                        "verified": sig_info.get("verified", "Unsigned / Unverified"),
                        "product": sig_info.get("product", ""),
                        "signers": sig_info.get("signers", ""),
                        "copyright": sig_info.get("copyright", ""),
                    },
                    "sandbox_verdicts": attrs.get("sandbox_verdicts", {}),
                    "crowdsourced_yara_count": len(attrs.get("crowdsourced_yara_results", []) or []),
                    "crowdsourced_ids_count": len(attrs.get("crowdsourced_ids_results", []) or []),
                    "tags": attrs.get("tags", []),
                    "vulnerabilities": cves,
                    "times_submitted": attrs.get("times_submitted", 0),
                    "first_submission_date": attrs.get("first_submission_date"),
                    "last_analysis_date": attrs.get("last_analysis_date"),
                }

            if ind_type == "domain":
                base = validate_outbound_url(f"https://www.virustotal.com/api/v3/domains/{indicator}", allow_private=False)
                resp = client.get(base, headers=headers)
                resp.raise_for_status()
                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                resolutions = []
                try:
                    r_url = validate_outbound_url(f"https://www.virustotal.com/api/v3/domains/{indicator}/resolutions?limit=5", allow_private=False)
                    r_resp = client.get(r_url, headers=headers)
                    if r_resp.status_code == 200:
                        for item in r_resp.json().get("data", [])[:5]:
                            ra = item.get("attributes", {})
                            resolutions.append({"ip_address": ra.get("ip_address", ""), "date": ra.get("date")})
                except Exception:
                    pass
                mal = int(stats.get("malicious", 0) or 0)
                susp = int(stats.get("suspicious", 0) or 0)
                return {
                    "configured": True,
                    "mode": "live",
                    "vt_link": f"https://www.virustotal.com/gui/domain/{indicator}",
                    "verdict": "malicious" if mal >= 3 else ("suspicious" if mal > 0 or susp > 1 else "clean"),
                    "stats": stats,
                    "registrar": attrs.get("registrar", ""),
                    "creation_date": attrs.get("creation_date"),
                    "categories": attrs.get("categories", {}),
                    "tags": attrs.get("tags", []),
                    "vulnerabilities": _extract_cves(attrs),
                    "passive_dns_history": resolutions,
                }

            if ind_type == "url":
                safe_target = validate_outbound_url(indicator, require_https_in_prod=False)
                uid = _vt_url_id(safe_target)
                base = validate_outbound_url(f"https://www.virustotal.com/api/v3/urls/{uid}", allow_private=False)
                resp = client.get(base, headers=headers)
                if resp.status_code == 404:
                    submit_url = validate_outbound_url("https://www.virustotal.com/api/v3/urls", allow_private=False)
                    sresp = client.post(submit_url, headers=headers, data={"url": safe_target})
                    sresp.raise_for_status()
                    analysis_id = sresp.json().get("data", {}).get("id", "")
                    return {
                        "configured": True,
                        "mode": "submitted",
                        "verdict": "pending",
                        "analysis_id": analysis_id,
                        "vt_link": f"https://www.virustotal.com/gui/url/{uid}",
                        "note": "URL submitted to VirusTotal for live analysis.",
                    }
                resp.raise_for_status()
                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                mal = int(stats.get("malicious", 0) or 0)
                susp = int(stats.get("suspicious", 0) or 0)
                return {
                    "configured": True,
                    "mode": "live",
                    "vt_link": f"https://www.virustotal.com/gui/url/{uid}",
                    "verdict": "malicious" if mal >= 2 else ("suspicious" if mal > 0 or susp > 1 else "clean"),
                    "stats": stats,
                    "final_url": attrs.get("last_final_url", safe_target),
                    "title": attrs.get("title", ""),
                    "http_response_code": attrs.get("last_http_response_code"),
                    "threat_names": attrs.get("threat_names", []),
                    "categories": attrs.get("categories", {}),
                    "vulnerabilities": _extract_cves(attrs),
                }
    except Exception as exc:
        return {"configured": True, "mode": "error", "verdict": "unknown", "error": safe_error_message(exc)}
    return {"configured": True, "mode": "unsupported_type", "verdict": "unknown"}


def _summarize_urlscan_result(res_json: dict[str, Any]) -> dict[str, Any]:
    task = res_json.get("task", {}) or {}
    page = res_json.get("page", {}) or {}
    verdicts = res_json.get("verdicts", {}) or {}
    overall = verdicts.get("overall", {}) or {}
    lists = res_json.get("lists", {}) or {}
    headers_map: dict[str, Any] = {}
    reqs = (res_json.get("data", {}) or {}).get("requests", []) or []
    if reqs:
        first_resp = (reqs[0].get("response", {}) or {}).get("response", {}) or {}
        headers_map = {str(k).lower(): v for k, v in (first_resp.get("headers", {}) or {}).items()}

    security_vulns: list[str] = []
    if headers_map:
        for hdr, label in (
            ("strict-transport-security", "Missing HSTS header"),
            ("content-security-policy", "Missing Content-Security-Policy (XSS risk)"),
            ("x-frame-options", "Missing X-Frame-Options (Clickjacking risk)"),
            ("x-content-type-options", "Missing X-Content-Type-Options"),
        ):
            if hdr not in headers_map:
                security_vulns.append(label)
    if str(page.get("url", "")).startswith("http://"):
        security_vulns.append("Unencrypted HTTP transport (no TLS)")

    score = int(overall.get("score", 0) or 0)
    mal = bool(overall.get("malicious", False))
    return {
        "uuid": task.get("uuid", ""),
        "scan_time": task.get("time", ""),
        "url": page.get("url") or task.get("url", ""),
        "domain": page.get("domain", ""),
        "ip": page.get("ip", ""),
        "asn": page.get("asn", ""),
        "asnname": page.get("asnname", ""),
        "country": page.get("country", ""),
        "title": page.get("title", ""),
        "tls_issuer": page.get("tlsIssuer", ""),
        "tls_valid_days": page.get("tlsValidDays"),
        "verdict": "malicious" if mal or score >= 50 else ("suspicious" if score > 0 else "clean"),
        "score": score,
        "categories": overall.get("categories", []),
        "brands": overall.get("brands", []),
        "contacted_ips": (lists.get("ips", []) or [])[:10],
        "contacted_domains": (lists.get("domains", []) or [])[:10],
        "web_security_findings": security_vulns,
        "report_url": task.get("reportURL") or (f"https://urlscan.io/result/{task.get('uuid')}/" if task.get("uuid") else ""),
        "screenshot_url": task.get("screenshotURL") or (f"https://urlscan.io/screenshots/{task.get('uuid')}.png" if task.get("uuid") else ""),
    }


def search_urlscan_history(conn: Any, indicator: str, ind_type: str) -> dict[str, Any]:
    """Search historical URLscan.io captures for IP, Domain, URL, or File Hash."""
    cfg = get_ti_provider_config(conn, include_secrets=True)
    us_key = cfg["urlscan_api_key"]
    headers = {"Accept": "application/json"}
    if us_key:
        headers["API-Key"] = us_key

    if ind_type == "ip":
        query = f"ip:{indicator}"
    elif ind_type == "domain":
        query = f"domain:{indicator}"
    elif ind_type == "url":
        parsed = urlparse(validate_outbound_url(indicator, require_https_in_prod=False))
        query = f"domain:{parsed.hostname}" if parsed.hostname else f'page.url:"{indicator}"'
    elif ind_type == "hash":
        query = f"hash:{indicator}"
    else:
        query = indicator

    try:
        search_url = validate_outbound_url(f"https://urlscan.io/api/v1/search/?q={quote(query)}&size=5", allow_private=False)
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(search_url, headers=headers)
            resp.raise_for_status()
            body = resp.json()
            raw_results = body.get("results", []) or []
            scans = []
            for item in raw_results[:5]:
                task = item.get("task", {}) or {}
                page = item.get("page", {}) or {}
                verdicts = (item.get("verdicts", {}) or {}).get("overall", {}) or {}
                uid = task.get("uuid") or item.get("_id", "")
                scans.append(
                    {
                        "uuid": uid,
                        "time": task.get("time", ""),
                        "url": page.get("url") or task.get("url", ""),
                        "domain": page.get("domain", ""),
                        "ip": page.get("ip", ""),
                        "asn": page.get("asn", ""),
                        "asnname": page.get("asnname", ""),
                        "country": page.get("country", ""),
                        "title": page.get("title", ""),
                        "tls_issuer": page.get("tlsIssuer", ""),
                        "score": int(verdicts.get("score", 0) or 0),
                        "malicious": bool(verdicts.get("malicious", False)),
                        "report_url": f"https://urlscan.io/result/{uid}/" if uid else "",
                        "screenshot_url": item.get("screenshot") or (f"https://urlscan.io/screenshots/{uid}.png" if uid else ""),
                    }
                )
            return {
                "configured": bool(us_key),
                "mode": "live",
                "query": query,
                "total_historical_scans": int(body.get("total", len(scans)) or len(scans)),
                "recent_scans": scans,
            }
    except Exception as exc:
        return {
            "configured": bool(us_key),
            "mode": "error",
            "query": query,
            "error": safe_error_message(exc),
            "recent_scans": [],
        }


def submit_urlscan(
    conn: Any,
    target_url: str,
    visibility: str = "unlisted",
    tenant_id: str = "acme-corp",
    actor: str = "SOCAnalyst",
) -> dict[str, Any]:
    """Submit a live URL scan to URLscan.io (SSRF-validated target) and fetch/record results."""
    safe_target = validate_outbound_url(target_url, require_https_in_prod=False)
    cfg = get_ti_provider_config(conn, include_secrets=True)
    us_key = cfg["urlscan_api_key"]
    if not us_key:
        raise ValueError("URLscan API key is required for submitting live active URL scans (configure it in Integrations).")

    api_endpoint = validate_outbound_url("https://urlscan.io/api/v1/scan/", allow_private=False)
    with httpx.Client(timeout=12.0) as client:
        resp = client.post(
            api_endpoint,
            headers={"API-Key": us_key, "Content-Type": "application/json"},
            json={"url": safe_target, "visibility": visibility},
        )
        resp.raise_for_status()
        sub = resp.json()

    scan_uuid = sub.get("uuid", "")
    result_api = sub.get("api") or (f"https://urlscan.io/api/v1/result/{scan_uuid}/" if scan_uuid else "")
    summary: dict[str, Any] = {
        "uuid": scan_uuid,
        "submitted_url": safe_target,
        "visibility": visibility,
        "status": "submitted",
        "report_url": sub.get("result") or f"https://urlscan.io/result/{scan_uuid}/",
        "screenshot_url": f"https://urlscan.io/screenshots/{scan_uuid}.png" if scan_uuid else "",
    }
    if result_api:
        try:
            r_url = validate_outbound_url(result_api, allow_private=False)
            with httpx.Client(timeout=6.0) as client:
                r_resp = client.get(r_url, headers={"API-Key": us_key})
                if r_resp.status_code == 200:
                    summary = _summarize_urlscan_result(r_resp.json())
                    summary["status"] = "completed"
        except Exception:
            pass

    _record_indicator_history(
        conn,
        tenant_id=tenant_id,
        indicator=safe_target,
        ioc_type="url",
        source_provider="urlscan.io",
        verdict=summary.get("verdict", "submitted"),
        risk_score=int(summary.get("score", 20) or 20),
        summary=f"URLscan submission ({visibility}) -> {summary.get('report_url', scan_uuid)}",
        details=summary,
    )
    record_audit(conn, actor, "URLSCAN_SUBMITTED", safe_target[:120], f"uuid={scan_uuid}, visibility={visibility}", tenant_id=tenant_id)
    return summary


def fetch_urlscan_result(conn: Any, scan_uuid: str) -> dict[str, Any]:
    if not re.match(r"^[A-Za-z0-9-]{8,80}$", scan_uuid or ""):
        raise ValueError("Invalid URLscan UUID.")
    cfg = get_ti_provider_config(conn, include_secrets=True)
    headers = {"Accept": "application/json"}
    if cfg["urlscan_api_key"]:
        headers["API-Key"] = cfg["urlscan_api_key"]
    url = validate_outbound_url(f"https://urlscan.io/api/v1/result/{scan_uuid}/", allow_private=False)
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(url, headers=headers)
        if resp.status_code == 404:
            return {"uuid": scan_uuid, "status": "pending", "message": "URLscan result is still processing; retry shortly."}
        resp.raise_for_status()
        parsed = _summarize_urlscan_result(resp.json())
        parsed["status"] = "completed"
        return parsed


def _record_indicator_history(
    conn: Any,
    tenant_id: str,
    indicator: str,
    ioc_type: str,
    source_provider: str,
    verdict: str,
    risk_score: int,
    summary: str,
    details: dict[str, Any],
) -> None:
    conn.execute(
        """
        INSERT INTO indicator_history (
            id, tenant_id, indicator, ioc_type, source_provider, verdict, risk_score, summary, details_json, observed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"HIST-{uuid.uuid4().hex[:8].upper()}",
            tenant_id or "acme-corp",
            indicator.lower(),
            ioc_type,
            source_provider,
            verdict,
            max(0, min(100, int(risk_score))),
            summary[:400],
            json.dumps(details)[:8000],
            utc_now(),
        ),
    )


def get_indicator_history(conn: Any, indicator: str, tenant_id: str = "") -> dict[str, Any]:
    needle = indicator.strip().lower()
    if not needle:
        return {"indicator": "", "internal_alerts": [], "investigation_timeline": [], "ioc_record": None}

    ioc_row = conn.execute("SELECT * FROM iocs WHERE LOWER(indicator) = ?", (needle,)).fetchone()
    if tenant_id and tenant_id != "all":
        alert_rows = conn.execute(
            """
            SELECT id, title, source, severity, risk_score, status, hostname, src_ip, created_at
            FROM alerts
            WHERE tenant_id = ? AND (LOWER(src_ip) = ? OR LOWER(dst_ip) = ? OR LOWER(entities_json) LIKE ? OR LOWER(raw_log_json) LIKE ?)
            ORDER BY created_at DESC LIMIT 25
            """,
            (tenant_id, needle, needle, f"%{needle}%", f"%{needle}%"),
        ).fetchall()
        hist_rows = conn.execute(
            "SELECT * FROM indicator_history WHERE LOWER(indicator) = ? AND tenant_id IN (?, 'all') ORDER BY observed_at DESC LIMIT 25",
            (needle, tenant_id),
        ).fetchall()
    else:
        alert_rows = conn.execute(
            """
            SELECT id, title, source, severity, risk_score, status, hostname, src_ip, created_at
            FROM alerts
            WHERE LOWER(src_ip) = ? OR LOWER(dst_ip) = ? OR LOWER(entities_json) LIKE ? OR LOWER(raw_log_json) LIKE ?
            ORDER BY created_at DESC LIMIT 25
            """,
            (needle, needle, f"%{needle}%", f"%{needle}%"),
        ).fetchall()
        hist_rows = conn.execute(
            "SELECT * FROM indicator_history WHERE LOWER(indicator) = ? ORDER BY observed_at DESC LIMIT 25",
            (needle,),
        ).fetchall()

    return {
        "indicator": indicator.strip(),
        "ioc_record": dict(ioc_row) if ioc_row else None,
        "internal_alerts": [dict(r) for r in alert_rows],
        "investigation_timeline": [
            {
                "id": r["id"],
                "source_provider": r["source_provider"],
                "verdict": r["verdict"],
                "risk_score": r["risk_score"],
                "summary": r["summary"],
                "observed_at": r["observed_at"],
            }
            for r in hist_rows
        ],
    }


def list_file_integrity_baselines(conn: Any, tenant_id: str = "") -> list[dict[str, Any]]:
    if tenant_id and tenant_id != "all":
        rows = conn.execute("SELECT * FROM file_integrity_baselines WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 100", (tenant_id,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM file_integrity_baselines ORDER BY updated_at DESC LIMIT 100").fetchall()
    return [dict(r) for r in rows]


def verify_or_register_file_integrity(
    conn: Any,
    file_name: str,
    sha256: str,
    expected_sha256: str = "",
    register_baseline: bool = False,
    signer_subject: str = "",
    notes: str = "",
    tenant_id: str = "acme-corp",
    actor: str = "SOCAnalyst",
) -> dict[str, Any]:
    clean_hash = sha256.strip().lower()
    if not _HASH_RE.match(clean_hash):
        raise ValueError("Invalid cryptographic hash (supply SHA-256, SHA-1, or MD5 hex string).")
    clean_expected = expected_sha256.strip().lower()
    clean_name = file_name.strip()[:256]
    now = utc_now()

    vt_report = query_virustotal_deep(conn, clean_hash, "hash")
    ioc_hit = conn.execute("SELECT * FROM iocs WHERE LOWER(indicator) = ?", (clean_hash,)).fetchone()
    existing_base = conn.execute(
        "SELECT * FROM file_integrity_baselines WHERE tenant_id = ? AND LOWER(file_path_or_name) = ?",
        (tenant_id, clean_name.lower()),
    ).fetchone()

    ref_hash = clean_expected or (existing_base["expected_sha256"] if existing_base else "")
    integrity_status = "UNTRACKED"
    tamper_alert = None

    if register_baseline and not clean_expected:
        bid = existing_base["id"] if existing_base else f"FIM-{uuid.uuid4().hex[:8].upper()}"
        sig_str = signer_subject or (vt_report.get("integrity_signature", {}) or {}).get("signers", "")
        conn.execute(
            """
            INSERT INTO file_integrity_baselines (
                id, tenant_id, file_path_or_name, expected_sha256, signer_subject, status,
                last_checked_sha256, integrity_state, notes, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'trusted', ?, 'TRUSTED_MATCH', ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                expected_sha256 = excluded.expected_sha256,
                signer_subject = excluded.signer_subject,
                last_checked_sha256 = excluded.last_checked_sha256,
                integrity_state = excluded.integrity_state,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (bid, tenant_id, clean_name, clean_hash, sig_str, clean_hash, notes[:500], now),
        )
        integrity_status = "BASELINE_REGISTERED"
    elif ref_hash:
        if clean_hash == ref_hash:
            integrity_status = "TRUSTED_MATCH"
        else:
            integrity_status = "TAMPERED_MISMATCH"
            tamper_alert = detector.analyze_and_ingest(
                conn=conn,
                source="fim:file_integrity_monitor",
                raw_log={
                    "event_type": "fim_unauthorized_modification",
                    "EventCode": 4663,
                    "object_name": clean_name,
                    "expected_sha256": ref_hash,
                    "observed_sha256": clean_hash,
                    "message": f"CRITICAL File Integrity Mismatch on {clean_name}: expected {ref_hash}, observed {clean_hash}",
                },
                scenario_id="FIM-INTEGRITY-CHECK",
                auto_correlate=True,
                auto_soar=False,
                tenant_id=tenant_id,
            )
        if existing_base:
            conn.execute(
                "UPDATE file_integrity_baselines SET last_checked_sha256 = ?, integrity_state = ?, updated_at = ? WHERE id = ?",
                (clean_hash, integrity_status, now, existing_base["id"]),
            )

    if ioc_hit or vt_report.get("verdict") == "malicious":
        integrity_status = "MALICIOUS_ARTIFACT" if integrity_status == "UNTRACKED" else f"{integrity_status}_MALICIOUS"

    _record_indicator_history(
        conn,
        tenant_id=tenant_id,
        indicator=clean_hash,
        ioc_type="hash",
        source_provider="fim+virustotal",
        verdict=integrity_status.lower(),
        risk_score=95 if "MALICIOUS" in integrity_status or "TAMPERED" in integrity_status else 15,
        summary=f"File {clean_name} -> {integrity_status}",
        details={"file_name": clean_name, "expected_sha256": ref_hash, "vt_verdict": vt_report.get("verdict")},
    )
    record_audit(conn, actor, "FILE_INTEGRITY_CHECKED", clean_name, f"sha256={clean_hash[:16]}... status={integrity_status}", tenant_id=tenant_id)
    return {
        "file_name": clean_name,
        "sha256": clean_hash,
        "expected_sha256": ref_hash,
        "integrity_status": integrity_status,
        "ioc_match": dict(ioc_hit) if ioc_hit else None,
        "virustotal": vt_report,
        "tamper_alert": tamper_alert,
        "checked_at": now,
    }


def investigate_indicator_deep(
    conn: Any,
    indicator: str,
    indicator_type: str = "auto",
    submit_active_urlscan: bool = False,
    urlscan_visibility: str = "unlisted",
    expected_sha256: str = "",
    file_name: str = "",
    tenant_id: str = "acme-corp",
    actor: str = "SOCAnalyst",
) -> dict[str, Any]:
    """Unified multi-source AI Threat Intelligence dossier across VT, URLscan, AbuseIPDB/OTX, FIM, and AEGIS history."""
    clean_ind = indicator.strip()
    ind_type = detect_indicator_type(clean_ind, hint=indicator_type)
    local_enrich = threat_intel.enrich_indicators(conn, clean_ind)
    history = get_indicator_history(conn, clean_ind, tenant_id=tenant_id)

    vt_data = query_virustotal_deep(conn, clean_ind, ind_type)
    urlscan_hist = search_urlscan_history(conn, clean_ind, ind_type) if ind_type in ("ip", "domain", "url", "hash") else {"mode": "not_applicable", "recent_scans": []}

    active_urlscan = None
    if submit_active_urlscan and ind_type == "url":
        try:
            active_urlscan = submit_urlscan(conn, clean_ind, visibility=urlscan_visibility, tenant_id=tenant_id, actor=actor)
        except Exception as exc:
            active_urlscan = {"status": "error", "error": safe_error_message(exc)}

    fim_check = None
    if ind_type == "hash" and (expected_sha256 or file_name):
        fim_check = verify_or_register_file_integrity(
            conn,
            file_name=file_name or clean_ind[:16],
            sha256=clean_ind,
            expected_sha256=expected_sha256,
            tenant_id=tenant_id,
            actor=actor,
        )

    # Aggregate vulnerabilities, reputation, and history into unified risk score
    vulns: set[str] = set()
    for cve in _extract_cves(clean_ind):
        vulns.add(cve)
    for cve in vt_data.get("vulnerabilities", []) or []:
        vulns.add(cve)
    if active_urlscan and active_urlscan.get("web_security_findings"):
        vulns.update(active_urlscan["web_security_findings"])

    risk = 10
    verdict = "clean"
    reasons: list[str] = []

    if local_enrich["malicious_matches"] > 0:
        risk = max(risk, 85)
        verdict = "malicious"
        reasons.append(f"Matched {local_enrich['malicious_matches']} known IOC(s) in AEGIS/external threat feeds.")

    if vt_data.get("verdict") == "malicious":
        mal_cnt = (vt_data.get("stats") or {}).get("malicious", 0)
        risk = max(risk, 88)
        verdict = "malicious"
        reasons.append(f"VirusTotal flagged indicator as MALICIOUS ({mal_cnt} AV engines).")
    elif vt_data.get("verdict") == "suspicious":
        risk = max(risk, 58)
        if verdict != "malicious":
            verdict = "suspicious"
        reasons.append("VirusTotal reported suspicious engine detections.")

    for scan in urlscan_hist.get("recent_scans", []):
        if scan.get("malicious") or int(scan.get("score", 0)) >= 50:
            risk = max(risk, 80)
            verdict = "malicious"
            reasons.append(f"URLscan historical capture ({scan.get('uuid')}) flagged malicious behavior.")
            break

    if active_urlscan and active_urlscan.get("verdict") == "malicious":
        risk = max(risk, 85)
        verdict = "malicious"
        reasons.append("Live URLscan active capture detected malicious verdict.")

    if len(history["internal_alerts"]) > 0:
        risk = max(risk, min(95, 50 + len(history["internal_alerts"]) * 10))
        if verdict == "clean":
            verdict = "suspicious"
        reasons.append(f"Observed in {len(history['internal_alerts'])} internal AEGIS alert(s) historically.")

    if fim_check and "TAMPERED" in fim_check.get("integrity_status", ""):
        risk = 96
        verdict = "malicious"
        reasons.append(f"File Integrity Mismatch detected against baseline for {fim_check['file_name']}.")

    if vulns:
        risk = max(risk, 55)
        reasons.append(f"Associated CVEs / web security vulnerabilities identified: {', '.join(sorted(vulns)[:6])}.")

    ai_assessment = {
        "verdict": verdict.upper(),
        "risk_score": risk,
        "summary": (
            f"Unified Dossier for {ind_type.upper()} `{clean_ind}`: Verdict={verdict.upper()} ({risk}/100). "
            + (" ".join(reasons) if reasons else "No malicious detections across configured intelligence sources.")
        ),
        "vulnerabilities_detected": sorted(vulns),
        "recommended_actions": [
            "Block indicator at perimeter WAF / DNS sinkhole / EDR IOC policy." if verdict == "malicious" else "Continue passive telemetry monitoring.",
            "Correlate historical passive DNS / communicating hashes with internal endpoint logs." if ind_type in ("ip", "domain") else "Verify cryptographic signer and baseline integrity across endpoints.",
            "Patch or mitigate any referenced CVEs / missing HTTP security headers.",
        ],
    }

    _record_indicator_history(
        conn,
        tenant_id=tenant_id,
        indicator=clean_ind,
        ioc_type=ind_type,
        source_provider="unified_vt_urlscan_ai",
        verdict=verdict,
        risk_score=risk,
        summary=ai_assessment["summary"],
        details={"vt_verdict": vt_data.get("verdict"), "urlscan_count": len(urlscan_hist.get("recent_scans", [])), "vulns": sorted(vulns)},
    )
    record_audit(conn, actor, "THREAT_INTEL_DEEP_LOOKUP", clean_ind[:100], f"type={ind_type}, verdict={verdict}, risk={risk}", tenant_id=tenant_id)

    return {
        "indicator": clean_ind,
        "indicator_type": ind_type,
        "verdict": verdict,
        "risk_score": risk,
        "local_enrichment": local_enrich,
        "virustotal": vt_data,
        "urlscan_history": urlscan_hist,
        "urlscan_active": active_urlscan,
        "file_integrity": fim_check,
        "history": history,
        "ai_assessment": ai_assessment,
        "investigated_at": utc_now(),
    }
