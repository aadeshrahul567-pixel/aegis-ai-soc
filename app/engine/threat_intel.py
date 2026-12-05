from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from typing import Any

from app.db import json_loads, record_audit, utc_now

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


def enrich_indicators(conn: sqlite3.Connection, query_text: str) -> dict[str, Any]:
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

    # If user passed a bare string that regex didn't catch, still check exact match
    stripped = query_text.strip().lower()
    if stripped and not any(c[0] == stripped for c in candidates) and " " not in stripped:
        candidates.append((stripped, "unknown"))

    results: list[dict[str, Any]] = []
    malicious_count = 0
    for ind, ioc_type in candidates:
        row = conn.execute("SELECT * FROM iocs WHERE LOWER(indicator) = ?", (ind.lower(),)).fetchone()
        if row:
            malicious_count += 1
            results.append(
                {
                    "indicator": row["indicator"],
                    "ioc_type": row["ioc_type"],
                    "verdict": "malicious",
                    "threat_level": row["threat_level"],
                    "confidence": row["confidence"],
                    "source_feed": row["source_feed"],
                    "tags": json_loads(row["tags_json"], []),
                    "mitre_techniques": json_loads(row["mitre_techniques_json"], []),
                    "description": row["description"],
                    "context": _simulated_geo_context(row["indicator"], row["ioc_type"]),
                    "hit_count": row["hit_count"],
                }
            )
        else:
            geo = _simulated_geo_context(ind, ioc_type)
            verdict = "suspicious" if geo.get("domain_age_days", 100) < 30 else "clean"
            results.append(
                {
                    "indicator": ind,
                    "ioc_type": ioc_type,
                    "verdict": verdict,
                    "threat_level": "medium" if verdict == "suspicious" else "info",
                    "confidence": 55 if verdict == "suspicious" else 15,
                    "source_feed": "Heuristic GeoIP/WHOIS Lookup",
                    "tags": ["newly-observed"] if verdict == "suspicious" else [],
                    "mitre_techniques": [],
                    "description": "No direct match in threat feeds; evaluated via local heuristic reputation.",
                    "context": geo,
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
