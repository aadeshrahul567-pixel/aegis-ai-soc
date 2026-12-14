from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.db import json_loads, record_audit, utc_now
from app.security import validate_outbound_url

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:xyz|top|io|ru|cn|tk|cc|net|com|org|info|biz|dev|cloud)\b"
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
PKG_RE = re.compile(r"\b[a-z0-9][a-z0-9._-]{2,}@\d+\.\d+\.\d+\b")

MITRE_CATALOG: list[dict[str, Any]] = [
    {
        "tactic": "Initial Access",
        "techniques": [
            {"id": "T1078", "name": "Valid Accounts"},
            {"id": "T1566.001", "name": "Spearphishing Attachment"},
            {"id": "T1195.002", "name": "Compromise Software Supply Chain"},
        ],
    },
    {
        "tactic": "Execution",
        "techniques": [
            {"id": "T1059.001", "name": "PowerShell"},
            {"id": "T1204.002", "name": "Malicious File"},
            {"id": "T1059.007", "name": "JavaScript / Package Post-Install"},
        ],
    },
    {
        "tactic": "Persistence",
        "techniques": [
            {"id": "T1098", "name": "Account Manipulation"},
            {"id": "T1114.003", "name": "Email Forwarding Rule"},
        ],
    },
    {
        "tactic": "Privilege Escalation",
        "techniques": [
            {"id": "T1098.001", "name": "Additional Cloud Credentials"},
            {"id": "T1484", "name": "Domain / IAM Policy Modification"},
        ],
    },
    {
        "tactic": "Credential Access",
        "techniques": [
            {"id": "T1110.004", "name": "Credential Stuffing"},
            {"id": "T1621", "name": "MFA Request Generation"},
            {"id": "T1003.001", "name": "LSASS Memory"},
            {"id": "T1552.001", "name": "Credentials In Files (.env)"},
        ],
    },
    {
        "tactic": "Lateral Movement",
        "techniques": [
            {"id": "T1021.002", "name": "SMB/Windows Admin Shares"},
            {"id": "T1047", "name": "Windows Management Instrumentation"},
        ],
    },
    {
        "tactic": "Collection & Exfiltration",
        "techniques": [
            {"id": "T1530", "name": "Data from Cloud Storage Object"},
            {"id": "T1041", "name": "Exfiltration Over C2 Channel"},
        ],
    },
    {
        "tactic": "Command and Control",
        "techniques": [
            {"id": "T1071.001", "name": "Web Protocols (HTTPS Beaconing)"},
            {"id": "T1071.004", "name": "DNS Tunneling / Beaconing"},
        ],
    },
    {
        "tactic": "Impact",
        "techniques": [
            {"id": "T1490", "name": "Inhibit System Recovery (Shadow Copy Delete)"},
            {"id": "T1486", "name": "Data Encrypted for Impact"},
        ],
    },
]

SEED_IOCS: list[dict[str, Any]] = [
    {
        "indicator": "185.220.101.47",
        "ioc_type": "ip",
        "threat_level": "critical",
        "confidence": 96,
        "source_feed": "TorExit & Bulletproof Proxy Feed",
        "tags": ["tor-exit", "credential-stuffing", "iam-abuse"],
        "mitre_techniques": ["T1110.004", "T1078"],
        "description": "Known Tor exit / anonymizing proxy observed in credential stuffing and cloud IAM abuse campaigns.",
    },
    {
        "indicator": "91.214.124.88",
        "ioc_type": "ip",
        "threat_level": "high",
        "confidence": 91,
        "source_feed": "AlienVault OTX Enterprise Pulse",
        "tags": ["residential-proxy", "ato", "okta-spray"],
        "mitre_techniques": ["T1078", "T1621"],
        "description": "High-risk residential proxy exit in Frankfurt linked to enterprise SSO account takeovers.",
    },
    {
        "indicator": "45.142.212.61",
        "ioc_type": "ip",
        "threat_level": "critical",
        "confidence": 95,
        "source_feed": "Feodo / CobaltStrike C2 Tracker",
        "tags": ["c2", "ransomware-staging", "cobalt-strike"],
        "mitre_techniques": ["T1071.001", "T1059.001"],
        "description": "Active C2 listener associated with post-exploitation PowerShell loaders and ransomware affiliates.",
    },
    {
        "indicator": "104.244.76.19",
        "ioc_type": "ip",
        "threat_level": "high",
        "confidence": 88,
        "source_feed": "CloudSec Threat Feed",
        "tags": ["data-exfil", "cloud-scanner"],
        "mitre_techniques": ["T1530"],
        "description": "External staging server associated with unauthorized S3 object bulk downloads.",
    },
    {
        "indicator": "cdn-telemetry-sync.xyz",
        "ioc_type": "domain",
        "threat_level": "critical",
        "confidence": 94,
        "source_feed": "URLhaus / SupplyChain Intel",
        "tags": ["c2-domain", "supply-chain", "dns-beacon"],
        "mitre_techniques": ["T1071.001", "T1071.004", "T1041"],
        "description": "Newly registered lookalike telemetry domain receiving periodic encoded beacons from compromised CI/CD packages.",
    },
    {
        "indicator": "invoice-portal-verify.top",
        "ioc_type": "domain",
        "threat_level": "high",
        "confidence": 90,
        "source_feed": "PhishTank Enterprise Feed",
        "tags": ["phishing", "payload-delivery"],
        "mitre_techniques": ["T1566.001", "T1204.002"],
        "description": "Malicious payload staging domain used in finance department spearphishing waves.",
    },
    {
        "indicator": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ioc_type": "sha256",
        "threat_level": "medium",
        "confidence": 75,
        "source_feed": "Internal Artifact Watchlist",
        "tags": ["empty-payload-marker"],
        "mitre_techniques": ["T1204.002"],
        "description": "Zero-byte placeholder artifact indicator used for detection pipeline verification.",
    },
    {
        "indicator": "7d9f4a2e8b1c6d0f3a5e7c9b1d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f",
        "ioc_type": "sha256",
        "threat_level": "critical",
        "confidence": 98,
        "source_feed": "MalwareBazaar / EDR Threat Share",
        "tags": ["ransomware-dropper", "loader", "lockbit-pattern"],
        "mitre_techniques": ["T1059.001", "T1490", "T1486"],
        "description": "Confirmed malicious stage-1 loader hash dropping credential dumper and invoking shadow copy deletion.",
    },
    {
        "indicator": "4c8a1f9e3b2d7a6c5e0f8d1b3a9c7e5f2d4b6a8c0e1f3d5b7a9c2e4f6d8b0a1c",
        "ioc_type": "sha256",
        "threat_level": "high",
        "confidence": 92,
        "source_feed": "EDR Hash Reputation",
        "tags": ["lsass-dumper", "credential-access"],
        "mitre_techniques": ["T1003.001"],
        "description": "Unsigned memory-dumping binary targeting lsass.exe process handle.",
    },
    {
        "indicator": "auth-helper-utils@2.4.1",
        "ioc_type": "package",
        "threat_level": "critical",
        "confidence": 97,
        "source_feed": "OSV / OpenSSF Malicious Packages",
        "tags": ["supply-chain", "typosquat", "postinstall-stealer"],
        "mitre_techniques": ["T1195.002", "T1059.007", "T1552.001"],
        "description": "Trojanized package version containing obfuscated postinstall hook that harvests .env secrets and beacons to C2.",
    },
    {
        "indicator": "billing-alert@invoice-portal-verify.top",
        "ioc_type": "email",
        "threat_level": "high",
        "confidence": 89,
        "source_feed": "Email Gateway Threat Intel",
        "tags": ["spearphishing", "bec"],
        "mitre_techniques": ["T1566.001"],
        "description": "External sender linked to macro-weaponized invoice lures.",
    },
]


def seed_threat_intel(conn: sqlite3.Connection) -> None:
    now = utc_now()
    for item in SEED_IOCS:
        existing = conn.execute(
            "SELECT indicator FROM iocs WHERE indicator = ?", (item["indicator"],)
        ).fetchone()
        if not existing:
            conn.execute(
                """
                INSERT INTO iocs (
                    indicator, ioc_type, threat_level, confidence, source_feed,
                    tags_json, mitre_techniques_json, description, first_seen, last_seen, hit_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    item["indicator"],
                    item["ioc_type"],
                    item["threat_level"],
                    item["confidence"],
                    item["source_feed"],
                    json.dumps(item["tags"]),
                    json.dumps(item["mitre_techniques"]),
                    item["description"],
                    now,
                    now,
                ),
            )


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved)
    except ValueError:
        return False


def extract_indicators(data: Any) -> dict[str, list[str]]:
    text = data if isinstance(data, str) else json.dumps(data)
    ips = sorted({ip for ip in IPV4_RE.findall(text)})
    hashes = sorted({h.lower() for h in SHA256_RE.findall(text)})
    emails = sorted({e.lower() for e in EMAIL_RE.findall(text)})
    packages = sorted({p.lower() for p in PKG_RE.findall(text)})
    domains = sorted(
        {
            d.lower()
            for d in DOMAIN_RE.findall(text)
            if not any(e.endswith("@" + d.lower()) for e in emails)
        }
    )
    return {
        "ips": ips,
        "public_ips": [ip for ip in ips if _is_public_ip(ip)],
        "domains": domains,
        "hashes": hashes,
        "emails": emails,
        "packages": packages,
    }


def _simulated_geo_context(indicator: str, ioc_type: str) -> dict[str, Any]:
    if ioc_type == "ip":
        if indicator.startswith("185.220."):
            return {"country": "NL / Tor Exit", "asn": "AS205100 (F3Netze Tor Exit)", "reputation": "High-Risk Anonymizer"}
        if indicator.startswith("91.214."):
            return {"country": "DE (Frankfurt)", "asn": "AS49505 (Residential Proxy Pool)", "reputation": "Suspicious Proxy"}
        if indicator.startswith("45.142."):
            return {"country": "NL (Amsterdam)", "asn": "AS44477 (Stark Industries)", "reputation": "Known C2 Hosting"}
        if indicator.startswith("104.244."):
            return {"country": "US / LU", "asn": "AS53667 (FranTech)", "reputation": "Offshore Staging"}
        try:
            if not _is_public_ip(indicator):
                return {"country": "Internal RFC1918", "asn": "Corporate LAN", "reputation": "Internal Asset"}
        except ValueError:
            pass
        return {"country": "Unknown External", "asn": "External BGP", "reputation": "Unverified"}
    if ioc_type == "domain":
        if indicator.endswith((".xyz", ".top", ".tk", ".ru")):
            return {"registrar": "Low-Cost Registrar", "domain_age_days": 6, "reputation": "Newly Registered / High Risk"}
        return {"registrar": "Standard Registrar", "domain_age_days": 940, "reputation": "Neutral"}
    return {"reputation": "Artifact Check Completed"}


def _read_provider_key(conn: Any, col: str, env_name: str) -> str:
    try:
        from app.security import decrypt_secret

        row = conn.execute("SELECT * FROM ti_provider_config WHERE id = 1").fetchone()
        if row and row[col]:
            val = decrypt_secret(row[col])
            if val:
                return val
    except Exception:
        pass
    return os.environ.get(env_name, "").strip()


def _fetch_live_threat_intel(indicator: str, ioc_type: str, conn: Any = None) -> dict[str, Any] | None:
    """Query configured live Threat Intel APIs (AbuseIPDB, VirusTotal, OTX) with strict SSRF checks."""
    abuse_key = _read_provider_key(conn, "abuseipdb_api_key_enc", "ABUSEIPDB_API_KEY") if conn is not None else os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    vt_key = _read_provider_key(conn, "virustotal_api_key_enc", "VIRUSTOTAL_API_KEY") if conn is not None else os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    otx_key = _read_provider_key(conn, "otx_api_key_enc", "OTX_API_KEY") if conn is not None else os.environ.get("OTX_API_KEY", "").strip()

    with httpx.Client(timeout=6.0) as client:
        if ioc_type == "ip" and _is_public_ip(indicator) and abuse_key:
            url = validate_outbound_url("https://api.abuseipdb.com/api/v2/check", allow_private=False)
            resp = client.get(
                url,
                headers={"Key": abuse_key, "Accept": "application/json"},
                params={"ipAddress": indicator, "maxAgeInDays": "90"},
            )
            resp.raise_for_status()
            d = resp.json().get("data", {})
            conf = int(d.get("abuseConfidenceScore", 0) or 0)
            return {
                "provider": "abuseipdb",
                "verdict": "malicious" if conf >= 50 else ("suspicious" if conf >= 15 else "clean"),
                "confidence": conf,
                "context": {
                    "country": d.get("countryCode", "Unknown"),
                    "asn": d.get("isp", "Unknown"),
                    "usage_type": d.get("usageType", ""),
                    "is_tor": bool(d.get("isTor", False)),
                    "total_reports": int(d.get("totalReports", 0) or 0),
                },
            }

        if vt_key and ioc_type in ("ip", "domain", "sha256"):
            vt_path = {"ip": f"ip_addresses/{indicator}", "domain": f"domains/{indicator}", "sha256": f"files/{indicator}"}[ioc_type]
            url = validate_outbound_url(f"https://www.virustotal.com/api/v3/{vt_path}", allow_private=False)
            resp = client.get(url, headers={"x-apikey": vt_key})
            resp.raise_for_status()
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0) or 0)
            susp = int(stats.get("suspicious", 0) or 0)
            total = max(1, sum(int(v or 0) for v in stats.values()))
            conf = min(100, round(((mal * 1.0 + susp * 0.5) / total) * 100))
            return {
                "provider": "virustotal",
                "verdict": "malicious" if mal >= 3 else ("suspicious" if mal > 0 or susp > 1 else "clean"),
                "confidence": max(conf, 75 if mal >= 3 else 15),
                "context": {
                    "country": attrs.get("country", "Unknown"),
                    "asn": str(attrs.get("as_owner", attrs.get("asn", "Unknown"))),
                    "malicious_engines": mal,
                    "suspicious_engines": susp,
                },
            }

        if otx_key and ioc_type in ("ip", "domain", "sha256"):
            otx_section = {"ip": "IPv4", "domain": "domain", "sha256": "file"}[ioc_type]
            url = validate_outbound_url(f"https://otx.alienvault.com/api/v1/indicators/{otx_section}/{indicator}/general", allow_private=False)
            resp = client.get(url, headers={"X-OTX-API-KEY": otx_key})
            resp.raise_for_status()
            body = resp.json()
            pulses = int(body.get("pulse_info", {}).get("count", 0) or 0)
            return {
                "provider": "otx",
                "verdict": "malicious" if pulses >= 3 else ("suspicious" if pulses > 0 else "clean"),
                "confidence": min(95, 45 + pulses * 8) if pulses > 0 else 15,
                "context": {
                    "country": body.get("country_name", "Unknown"),
                    "asn": body.get("asn", "Unknown"),
                    "pulse_count": pulses,
                },
            }
    return None


def _lookup_external_or_fallback(conn: Any, indicator: str, ioc_type: str) -> dict[str, Any]:
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    try:
        cached = conn.execute(
            "SELECT * FROM threat_intel_cache WHERE indicator = ? AND fetched_at >= ? ORDER BY fetched_at DESC LIMIT 1",
            (indicator.lower(), cutoff),
        ).fetchone()
        if cached:
            payload = json_loads(cached["payload_json"], {})
            return {
                "verdict": cached["verdict"],
                "confidence": cached["confidence"],
                "source_feed": f"Live Threat Intel ({cached['provider']}, cached)",
                "enrichment_source": f"cached:{cached['provider']}",
                "context": payload,
            }
    except Exception:
        pass

    try:
        live = _fetch_live_threat_intel(indicator, ioc_type, conn=conn)
        if live:
            now = utc_now()
            conn.execute(
                """
                INSERT INTO threat_intel_cache (indicator, provider, verdict, confidence, payload_json, fetched_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator, provider) DO UPDATE SET
                    verdict = excluded.verdict,
                    confidence = excluded.confidence,
                    payload_json = excluded.payload_json,
                    fetched_at = excluded.fetched_at
                """,
                (indicator.lower(), live["provider"], live["verdict"], live["confidence"], json.dumps(live["context"]), now),
            )
            return {
                "verdict": live["verdict"],
                "confidence": live["confidence"],
                "source_feed": f"Live Threat Intel ({live['provider']})",
                "enrichment_source": f"live:{live['provider']}",
                "context": live["context"],
            }
    except Exception as exc:
        geo = _simulated_geo_context(indicator, ioc_type)
        geo["live_lookup_error"] = str(exc)[:140]
        verdict = "suspicious" if geo.get("domain_age_days", 100) < 30 else "clean"
        return {
            "verdict": verdict,
            "confidence": 55 if verdict == "suspicious" else 15,
            "source_feed": "Synthetic Heuristic Fallback (Live TI unreachable)",
            "enrichment_source": "synthetic_fallback",
            "context": geo,
        }

    geo = _simulated_geo_context(indicator, ioc_type)
    verdict = "suspicious" if geo.get("domain_age_days", 100) < 30 else "clean"
    return {
        "verdict": verdict,
        "confidence": 55 if verdict == "suspicious" else 15,
        "source_feed": "Synthetic Heuristic Fallback (No external TI API key configured)",
        "enrichment_source": "synthetic_fallback",
        "context": geo,
    }


def enrich_indicators(conn: Any, query_text: str) -> dict[str, Any]:
    extracted = extract_indicators(query_text)
    candidates: list[tuple[str, str]] = []
    for ip in extracted["ips"]:
        candidates.append((ip, "ip"))
    for d in extracted["domains"]:
        candidates.append((d, "domain"))
    for h in extracted["hashes"]:
        candidates.append((h, "sha256"))
    for e in extracted["emails"]:
        candidates.append((e, "email"))
    for p in extracted["packages"]:
        candidates.append((p, "package"))

    stripped = query_text.strip().lower()
    if stripped and not any(c[0] == stripped for c in candidates) and " " not in stripped:
        candidates.append((stripped, "unknown"))

    results: list[dict[str, Any]] = []
    malicious_count = 0
    for ind, ioc_type in candidates:
        row = conn.execute("SELECT * FROM iocs WHERE LOWER(indicator) = ?", (ind.lower(),)).fetchone()
        if row:
            malicious_count += 1
            ext = _lookup_external_or_fallback(conn, row["indicator"], row["ioc_type"])
            ctx = dict(ext["context"])
            results.append(
                {
                    "indicator": row["indicator"],
                    "ioc_type": row["ioc_type"],
                    "verdict": "malicious",
                    "threat_level": row["threat_level"],
                    "confidence": max(row["confidence"], ext["confidence"]) if ext["verdict"] == "malicious" else row["confidence"],
                    "source_feed": row["source_feed"],
                    "enrichment_source": "local_ioc_db" if ext["enrichment_source"] == "synthetic_fallback" else ext["enrichment_source"],
                    "tags": json_loads(row["tags_json"], []),
                    "mitre_techniques": json_loads(row["mitre_techniques_json"], []),
                    "description": row["description"],
                    "context": ctx,
                    "hit_count": row["hit_count"],
                }
            )
        else:
            ext = _lookup_external_or_fallback(conn, ind, ioc_type)
            verdict = ext["verdict"]
            if verdict == "malicious":
                malicious_count += 1
            results.append(
                {
                    "indicator": ind,
                    "ioc_type": ioc_type,
                    "verdict": verdict,
                    "threat_level": "high" if verdict == "malicious" else ("medium" if verdict == "suspicious" else "info"),
                    "confidence": ext["confidence"],
                    "source_feed": ext["source_feed"],
                    "enrichment_source": ext["enrichment_source"],
                    "tags": ["newly-observed"] if verdict == "suspicious" else (["live-ti-hit"] if verdict == "malicious" else []),
                    "mitre_techniques": [],
                    "description": (
                        "Enriched via external Threat Intelligence API."
                        if ext["enrichment_source"].startswith(("live:", "cached:"))
                        else "No direct match in local feeds; evaluated via synthetic heuristic fallback."
                    ),
                    "context": ext["context"],
                    "hit_count": 0,
                }
            )

    return {
        "extracted": extracted,
        "total_indicators": len(results),
        "malicious_matches": malicious_count,
        "results": results,
    }


def list_iocs(conn: sqlite3.Connection, search: str = "", ioc_type: str = "") -> list[dict[str, Any]]:
    sql = "SELECT * FROM iocs WHERE 1=1"
    params: list[Any] = []
    if search:
        sql += " AND (LOWER(indicator) LIKE ? OR LOWER(description) LIKE ? OR LOWER(tags_json) LIKE ?)"
        like = f"%{search.lower()}%"
        params.extend([like, like, like])
    if ioc_type:
        sql += " AND ioc_type = ?"
        params.append(ioc_type)
    sql += " ORDER BY confidence DESC, hit_count DESC"
    rows = conn.execute(sql, params).fetchall()
    return [
        {
            "indicator": r["indicator"],
            "ioc_type": r["ioc_type"],
            "threat_level": r["threat_level"],
            "confidence": r["confidence"],
            "source_feed": r["source_feed"],
            "tags": json_loads(r["tags_json"], []),
            "mitre_techniques": json_loads(r["mitre_techniques_json"], []),
            "description": r["description"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "hit_count": r["hit_count"],
        }
        for r in rows
    ]


def add_ioc(conn: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    now = utc_now()
    indicator = payload["indicator"].strip()
    conn.execute(
        """
        INSERT INTO iocs (
            indicator, ioc_type, threat_level, confidence, source_feed,
            tags_json, mitre_techniques_json, description, first_seen, last_seen, hit_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        ON CONFLICT(indicator) DO UPDATE SET
            threat_level = excluded.threat_level,
            confidence = excluded.confidence,
            source_feed = excluded.source_feed,
            tags_json = excluded.tags_json,
            mitre_techniques_json = excluded.mitre_techniques_json,
            description = excluded.description,
            last_seen = excluded.last_seen
        """,
        (
            indicator,
            payload["ioc_type"],
            payload["threat_level"],
            payload["confidence"],
            payload["source_feed"],
            json.dumps(payload.get("tags", [])),
            json.dumps(payload.get("mitre_techniques", [])),
            payload.get("description", ""),
            now,
            now,
        ),
    )
    record_audit(conn, "SOC Analyst", "IOC_UPSERT", indicator, f"Added/updated {payload['ioc_type']} IOC")
    row = conn.execute("SELECT * FROM iocs WHERE indicator = ?", (indicator,)).fetchone()
    return {
        "indicator": row["indicator"],
        "ioc_type": row["ioc_type"],
        "threat_level": row["threat_level"],
        "confidence": row["confidence"],
        "source_feed": row["source_feed"],
        "tags": json_loads(row["tags_json"], []),
        "mitre_techniques": json_loads(row["mitre_techniques_json"], []),
        "description": row["description"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "hit_count": row["hit_count"],
    }


def get_mitre_heatmap(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    alert_rows = conn.execute("SELECT mitre_techniques_json, severity FROM alerts").fetchall()
    counts: dict[str, int] = {}
    max_sev: dict[str, str] = {}
    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for row in alert_rows:
        techs = json_loads(row["mitre_techniques_json"], [])
        sev = row["severity"]
        for t in techs:
            counts[t] = counts.get(t, 0) + 1
            if sev_rank.get(sev, 0) > sev_rank.get(max_sev.get(t, "info"), 0):
                max_sev[t] = sev

    matrix = []
    for tactic_group in MITRE_CATALOG:
        techs_out = []
        for tech in tactic_group["techniques"]:
            tid = tech["id"]
            techs_out.append(
                {
                    "id": tid,
                    "name": tech["name"],
                    "alert_count": counts.get(tid, 0),
                    "max_severity": max_sev.get(tid, "none"),
                }
            )
        matrix.append({"tactic": tactic_group["tactic"], "techniques": techs_out})
    return matrix
