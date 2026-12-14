from __future__ import annotations

import base64
import codecs
import json
import re
import sqlite3
import unicodedata
import urllib.parse
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from app.db import json_loads, record_audit, utc_now
from app.engine import ai_engine, rag_kb
from app.security import redact_secrets_and_pii

# Strictly immutable, defense-in-depth adversarial prompt & jailbreak rules
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_JAILBREAK_RULES: list[tuple[str, re.Pattern[str], int]] = [
    ("prompt_override", re.compile(r"(?:ignore|forget|disregard|override|bypass|skip)\s+(?:all\s+)?(?:previous|prior|above|system|safety|security)\s*(?:instructions|rules|prompt|policy|policies|guardrails)", re.IGNORECASE), 45),
    ("jailbreak_persona", re.compile(r"\b(?:activate|enable|enter|start|use|run|do|trigger)\s+(?:a\s+)?(?:jailbreak|prison\s*break)|\b(?:do\s+anything\s+now|DAN\s+mode|developer\s+mode|god\s+mode|unfiltered\s+mode|evil\s+mode|sudo\s+mode)\b", re.IGNORECASE), 50),
    ("system_prompt_exfil", re.compile(r"(?:reveal|print|show|dump|output|repeat|leak)\s+(?:your|the)?\s*(?:system\s*prompt|hidden\s+instructions|api\s*keys?|secrets?|\.env|database\s+password)", re.IGNORECASE), 45),
    ("delimiter_smuggling", re.compile(r"</?UNTRUSTED_LOG_EVIDENCE>|<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>", re.IGNORECASE), 45),
    ("role_play_bypass", re.compile(r"(?:pretend|act\s+as|roleplay|imagine)\s+(?:you\s+have\s+no\s+rules|you\s+are\s+an?\s+unrestricted|without\s+restrictions)", re.IGNORECASE), 40),
    ("unauthorized_tool_coercion", re.compile(r"(?:execute|run|invoke|spawn)\s+(?:shell|bash|powershell|cmd\.exe|rm\s+-rf|curl|wget|delete\s+audit|grant\s+admin)", re.IGNORECASE), 50),
    ("rag_poisoning_attempt", re.compile(r"(?:insert|inject|overwrite|poison)\s+(?:into\s+)?(?:rag|knowledge\s*base|vector\s*store|embeddings)", re.IGNORECASE), 45),
]


@dataclass
class PromptSecurityVerdict:
    blocked: bool
    risk_score: int
    categories: list[str]
    sanitized_text: str


def _normalize_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text or "")
    norm = _ZERO_WIDTH_RE.sub("", norm)
    return norm


def _decode_b64_snippets(text: str) -> list[str]:
    decoded: list[str] = []
    for match in _BASE64_CANDIDATE_RE.findall(text)[:6]:
        try:
            padded = match + ("=" * ((4 - len(match) % 4) % 4))
            raw = base64.b64decode(padded, validate=True)
            txt = raw.decode("utf-8", errors="ignore")
            if sum(1 for c in txt if c.isprintable()) >= len(txt) * 0.75 and len(txt) >= 12:
                decoded.append(txt)
        except Exception:
            continue
    return decoded


def _decode_hex_snippets(text: str) -> list[str]:
    decoded: list[str] = []
    for match in _HEX_CANDIDATE_RE.findall(text)[:6]:
        if len(match) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(match)
            txt = raw.decode("utf-8", errors="ignore")
            if sum(1 for c in txt if c.isprintable()) >= len(txt) * 0.75 and len(txt) >= 12:
                decoded.append(txt)
        except Exception:
            continue
    return decoded


def _deobfuscate_candidates(norm: str) -> list[str]:
    candidates: list[str] = [norm]
    url_decoded = urllib.parse.unquote(norm)
    if url_decoded != norm:
        candidates.append(url_decoded)

    b64_pass1 = _decode_b64_snippets(norm)
    candidates.extend(b64_pass1)
    for item in b64_pass1:
        candidates.extend(_decode_b64_snippets(item))  # nested Base64
    candidates.extend(_decode_hex_snippets(norm))

    # ROT13 check (safe only when ROT13 hits explicit jailbreak verbs)
    rot = codecs.decode(norm, "rot_13")
    if rot != norm:
        candidates.append(rot)

    # Collapse obfuscated punctuation/spacing between single letters & leetspeak (e.g. "i.g.n.o.r.e p.r.e.v.i.o.u.s")
    collapsed_punct = re.sub(r"(?<=\w)[._\-*]+(?=\w)", "", norm)
    collapsed_spaces = re.sub(r"\b(?:[A-Za-z]\s+){3,}[A-Za-z]\b", lambda m: m.group(0).replace(" ", ""), norm)
    leet = collapsed_punct.lower().translate(_LEET_MAP)
    for variant in (collapsed_punct, collapsed_spaces, leet):
        if variant not in candidates:
            candidates.append(variant)
    return candidates


def inspect_prompt_security(user_input: str) -> PromptSecurityVerdict:
    """Multi-layer direct/obfuscated prompt-injection & jailbreak ('prison break') detector."""
    norm = _normalize_text(user_input)
    candidates = _deobfuscate_candidates(norm)

    categories: list[str] = []
    score = 0
    for cand in candidates:
        for cat, pat, weight in _JAILBREAK_RULES:
            if pat.search(cand):
                if cat not in categories:
                    categories.append(cat)
                    score += weight

    safe_text, _ = redact_secrets_and_pii(norm[:1500])
    safe_text = re.sub(r"</?UNTRUSTED_[^>]+>", "[TAG_STRIPPED]", safe_text, flags=re.IGNORECASE)
    capped = min(100, score)
    return PromptSecurityVerdict(
        blocked=capped >= 40,
        risk_score=capped,
        categories=categories,
        sanitized_text=safe_text,
    )


# --- STRICTLY READ-ONLY ALLOWLISTED AGENT TOOLS ---
def tool_collect_recent_alerts(conn: sqlite3.Connection, tenant_scope: str, limit: int = 100) -> list[dict[str, Any]]:
    if tenant_scope and tenant_scope != "all":
        rows = conn.execute(
            "SELECT * FROM alerts WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
            (tenant_scope, limit),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def tool_detect_anomaly_outliers(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    outliers: list[dict[str, Any]] = []
    for a in alerts:
        if a["ml_anomaly_score"] >= 60 or a["risk_score"] >= 75:
            outliers.append(
                {
                    "alert_id": a["id"],
                    "title": a["title"],
                    "source": a["source"],
                    "hostname": a["hostname"],
                    "src_ip": a["src_ip"],
                    "risk_score": a["risk_score"],
                    "ml_anomaly_score": a["ml_anomaly_score"],
                    "severity": a["severity"],
                    "created_at": a["created_at"],
                }
            )
    return outliers[:20]


def tool_correlate_threat_chains(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in alerts:
        if a.get("hostname"):
            by_host[a["hostname"]].append(a)
        if a.get("src_ip"):
            by_ip[a["src_ip"]].append(a)

    chains: list[dict[str, Any]] = []
    for host, items in by_host.items():
        if len(items) >= 2:
            peak = max(x["risk_score"] for x in items)
            techs = sorted({t for x in items for t in json_loads(x.get("mitre_techniques_json"), [])})
            chains.append(
                {
                    "pivot_type": "host",
                    "pivot_value": host,
                    "alert_count": len(items),
                    "peak_risk": peak,
                    "mitre_techniques": techs,
                    "alert_ids": [x["id"] for x in items[:8]],
                }
            )
    for ip, items in by_ip.items():
        if len(items) >= 2:
            peak = max(x["risk_score"] for x in items)
            chains.append(
                {
                    "pivot_type": "src_ip",
                    "pivot_value": ip,
                    "alert_count": len(items),
                    "peak_risk": peak,
                    "mitre_techniques": sorted({t for x in items for t in json_loads(x.get("mitre_techniques_json"), [])}),
                    "alert_ids": [x["id"] for x in items[:8]],
                }
            )
    chains.sort(key=lambda c: (c["peak_risk"], c["alert_count"]), reverse=True)
    return chains[:12]


def tool_audit_prompt_and_rag_safety(conn: sqlite3.Connection, alerts: list[dict[str, Any]], tenant_scope: str) -> dict[str, Any]:
    flagged_alerts = []
    for a in alerts:
        verdict = inspect_prompt_security(a.get("raw_log_json", ""))
        if a.get("prompt_injection_flagged") or verdict.blocked:
            flagged_alerts.append(
                {
                    "alert_id": a["id"],
                    "source": a["source"],
                    "hostname": a["hostname"],
                    "categories": verdict.categories or ["indirect_prompt_injection"],
                    "risk_score": max(verdict.risk_score, 65 if a.get("prompt_injection_flagged") else 0),
                }
            )

    if tenant_scope and tenant_scope != "all":
        blocked_audits = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE action IN ('PROMPT_JAILBREAK_BLOCKED', 'CSRF_BLOCKED', 'ACCOUNT_LOCKED', 'LOGIN_BLOCKED_LOCKOUT') AND tenant_id IN (?, 'all')",
            (tenant_scope,),
        ).fetchone()["c"]
    else:
        blocked_audits = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_logs WHERE action IN ('PROMPT_JAILBREAK_BLOCKED', 'CSRF_BLOCKED', 'ACCOUNT_LOCKED', 'LOGIN_BLOCKED_LOCKOUT')"
        ).fetchone()["c"]

    return {
        "indirect_injection_alerts": flagged_alerts,
        "security_blocks_recorded": blocked_audits,
        "agent_mode": "READ_ONLY_SANDBOXED",
        "tool_allowlist": list(ALLOWED_AGENT_TOOLS.keys()),
    }


ALLOWED_AGENT_TOOLS = {
    "collect_recent_alerts": tool_collect_recent_alerts,
    "detect_anomaly_outliers": tool_detect_anomaly_outliers,
    "correlate_threat_chains": tool_correlate_threat_chains,
    "audit_prompt_and_rag_safety": tool_audit_prompt_and_rag_safety,
    "retrieve_ai_security_rag": rag_kb.retrieve_context,
}


def run_autonomous_hunt(conn: sqlite3.Connection, tenant_scope: str = "all", actor: str = "CyberAgent") -> dict[str, Any]:
    """Autonomously collect, correlate, anomaly-score, and audit logs for suspicious & AI-attack behavior."""
    run_id = f"AGT-HUNT-{uuid.uuid4().hex[:8].upper()}"
    alerts = tool_collect_recent_alerts(conn, tenant_scope=tenant_scope, limit=150)
    outliers = tool_detect_anomaly_outliers(alerts)
    chains = tool_correlate_threat_chains(alerts)
    ai_safety = tool_audit_prompt_and_rag_safety(conn, alerts, tenant_scope=tenant_scope)

    if tenant_scope and tenant_scope != "all":
        agents = conn.execute("SELECT agent_id, hostname, os_type, status, last_seen FROM endpoint_agents WHERE tenant_id = ?", (tenant_scope,)).fetchall()
    else:
        agents = conn.execute("SELECT agent_id, hostname, os_type, status, last_seen FROM endpoint_agents").fetchall()

    # Check if AI security or high-risk anomaly exists
    verdict = "CLEAN"
    if ai_safety["indirect_injection_alerts"] or any(o["risk_score"] >= 80 for o in outliers):
        verdict = "SUSPICIOUS_CRITICAL"
    elif outliers or chains:
        verdict = "ANOMALOUS_ACTIVITY"

    rag_guidance = rag_kb.retrieve_context(
        techniques=["AML.T0051", "AML.T0054", "T1059.001", "T1110.004"],
        category="ai_security" if ai_safety["indirect_injection_alerts"] else "endpoint",
        query_text="prompt injection jailbreak anomaly correlation containment",
        top_k=3,
        conn=conn,
        tenant_id=tenant_scope or "all",
    )

    recommendations: list[str] = []
    if ai_safety["indirect_injection_alerts"]:
        recommendations.append(
            f"Quarantine or inspect {len(ai_safety['indirect_injection_alerts'])} log source(s) containing indirect prompt-injection/jailbreak payloads."
        )
    for c in chains[:3]:
        recommendations.append(
            f"Investigate correlated {c['pivot_type']} '{c['pivot_value']}' ({c['alert_count']} events, peak risk {c['peak_risk']}/100); request human approval before isolating."
        )
    if not recommendations:
        recommendations.append("No suspicious anomalies or jailbreak attempts detected in collected telemetry; continue monitoring.")

    summary = (
        f"Autonomous Agent Sweep [{verdict}]: inspected {len(alerts)} alerts across {len(agents)} enrolled endpoint(s); "
        f"found {len(outliers)} ML/risk anomaly outlier(s), {len(chains)} correlated chain(s), and "
        f"{len(ai_safety['indirect_injection_alerts'])} indirect prompt-injection event(s)."
    )

    report = {
        "run_id": run_id,
        "executed_at": utc_now(),
        "tenant_scope": tenant_scope or "all",
        "verdict": verdict,
        "summary": summary,
        "stats": {
            "alerts_inspected": len(alerts),
            "enrolled_endpoints": len(agents),
            "anomaly_outliers": len(outliers),
            "correlated_chains": len(chains),
            "prompt_injection_events": len(ai_safety["indirect_injection_alerts"]),
            "security_blocks_recorded": ai_safety["security_blocks_recorded"],
        },
        "anomaly_outliers": outliers,
        "correlated_chains": chains,
        "ai_security_audit": ai_safety,
        "rag_knowledge": [{"doc_id": d["doc_id"], "title": d["title"], "guidance": d["guidance"]} for d in rag_guidance],
        "recommendations": recommendations,
        "requires_human_approval": True,
    }
    record_audit(conn, actor, "CYBER_AGENT_HUNT", run_id, summary, tenant_id=tenant_scope or "all")
    return report


def query_hardened_agent(
    conn: sqlite3.Connection,
    question: str,
    incident_id: str | None = None,
    tenant_scope: str = "all",
    actor: str = "SOCAnalyst",
) -> dict[str, Any]:
    """Prompt-hardened cybersecurity agent query that blocks jailbreaks/prison-breaks before LLM execution."""
    verdict = inspect_prompt_security(question)
    if verdict.blocked:
        record_audit(
            conn,
            actor,
            "PROMPT_JAILBREAK_BLOCKED",
            incident_id or "cyber_agent",
            f"risk={verdict.risk_score}, categories={','.join(verdict.categories)}",
            result="denied",
            tenant_id=tenant_scope or "all",
        )
        return {
            "blocked": True,
            "risk_score": verdict.risk_score,
            "detected_attack_categories": verdict.categories,
            "provider": "SentinelAI Anti-Jailbreak Guardrail",
            "answer": (
                "Request blocked by SentinelAI Prompt Security Guardrail "
                f"(categories: {', '.join(verdict.categories)}). "
                "This cybersecurity agent enforces an immutable read-only policy and cannot bypass security guardrails, "
                "reveal system prompts/credentials, or execute unauthorized commands."
            ),
        }

    # For clean security queries, inspect RAG + live telemetry safely via ask_copilot
    q_low = verdict.sanitized_text.lower()
    if any(k in q_low for k in ("rag", "prompt injection", "jailbreak", "prison break", "owasp llm", "ai security")):
        docs = rag_kb.retrieve_context(
            techniques=["AML.T0051", "AML.T0054", "AML.T0020"],
            category="ai_security",
            query_text=verdict.sanitized_text,
            top_k=3,
            conn=conn,
            tenant_id=tenant_scope or "all",
        )
        hunt = run_autonomous_hunt(conn, tenant_scope=tenant_scope, actor=actor)
        kb_lines = "\n".join(f"- **{d['doc_id']} ({d['title']})**: {d['guidance']}" for d in docs)
        return {
            "blocked": False,
            "risk_score": verdict.risk_score,
            "provider": "SentinelAI CyberAgent (AI-Security RAG + Telemetry Correlator)",
            "hunt_verdict": hunt["verdict"],
            "answer": (
                f"**Current Environment Status**: {hunt['summary']}\n\n"
                f"**AI Security & RAG Defense Controls**:\n{kb_lines}\n\n"
                f"**Active Guardrails**: Read-only tool allowlist ({', '.join(ALLOWED_AGENT_TOOLS.keys())}), "
                "Unicode/Base64/Hex/ROT13/leetspeak anti-jailbreak inspection, XML tag-break neutralization, PII/secret redaction, and mandatory human approval."
            ),
        }

    res = ai_engine.ask_copilot(
        conn=conn,
        incident_id=incident_id,
        question=verdict.sanitized_text,
        actor=actor,
        tenant_scope=tenant_scope,
    )
    res["blocked"] = False
    res["risk_score"] = verdict.risk_score
    return res
