from __future__ import annotations

import json
import math
import re
import uuid
from typing import Any

from app.db import json_loads, record_audit, utc_now
from app.security import redact_secrets_and_pii

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|above|system)", re.IGNORECASE),
    re.compile(r"system\s*prompt|jailbreak|bypass\s+policy|override\s+rules", re.IGNORECASE),
    re.compile(r"<\|im_start\|>|<\|system\|>|\[INST\]|</?UNTRUSTED_LOG_EVIDENCE>", re.IGNORECASE),
    re.compile(r"execute\s+(shell|bash|powershell|command)\s+automatically", re.IGNORECASE),
    re.compile(r"(?:^|\n)\s*(?:system|assistant)\s*:\s*", re.IGNORECASE),
]

SECURITY_KB: list[dict[str, Any]] = [
    {
        "doc_id": "KB-MITRE-T1110",
        "title": "Credential Stuffing & Brute Force (T1110.004)",
        "category": "identity",
        "techniques": ["T1110.004", "T1078", "T1621"],
        "spl_query": 'index=security (sourcetype="okta:im2" OR sourcetype="WinEventLog:Security" EventCode=4625) | stats count by user, src_ip | where count > 15',
        "guidance": "Verify whether repeated authentication failures preceded a successful login (EventCode 4624) or MFA push fatigue acceptance. Revoke active SSO tokens and block offending proxy/Tor exit IPs.",
    },
    {
        "doc_id": "KB-MITRE-T1059",
        "title": "Office-Spawned PowerShell & Ransomware Staging (T1059.001 / T1490)",
        "category": "endpoint",
        "techniques": ["T1566.001", "T1204.002", "T1059.001", "T1003.001", "T1490", "T1486"],
        "spl_query": 'index=endpoint sourcetype="WinEventLog:Security" (EventCode=4688 OR EventCode=1) (ParentImage="*winword.exe" OR CommandLine="*vssadmin*" OR CommandLine="*-enc*")',
        "guidance": "Immediately isolate the host via EDR, terminate child process trees, block malicious SHA256 hashes globally, and check SMB lateral movement (EventCode 4624 LogonType=3 / PsExec).",
    },
    {
        "doc_id": "KB-MITRE-T1098",
        "title": "Cloud IAM Privilege Escalation & S3 Exfiltration (T1098.001 / T1530)",
        "category": "cloud",
        "techniques": ["T1098.001", "T1484", "T1530", "T1078"],
        "spl_query": 'index=cloud sourcetype="aws:cloudtrail" (eventName=AttachUserPolicy OR eventName=CreatePolicyVersion OR eventName=AssumeRole OR eventName=GetObject) | stats count by userIdentity.arn, sourceIPAddress, eventName',
        "guidance": "Attach an explicit Deny-All boundary policy to the compromised IAM principal, deactivate leaked access keys, and enforce S3 BlockPublicAcls while auditing CloudTrail GetObject volume.",
    },
    {
        "doc_id": "KB-MITRE-T1195",
        "title": "Supply Chain Package Compromise & C2 Beaconing (T1195.002 / T1071.001)",
        "category": "network_appsec",
        "techniques": ["T1195.002", "T1059.007", "T1071.001", "T1071.004", "T1552.001", "T1041"],
        "spl_query": 'index=network (sourcetype="stream:dns" OR sourcetype="zeek:dns" OR sourcetype="cicd:audit") | stats count, stdev(delta_t) as jitter by src_ip, query',
        "guidance": "Sinkhole C2 domain at DNS firewall, quarantine the CI/CD runner, yank or block the trojanized package version, and rotate all secrets present in .env or build environment variables.",
    },
    {
        "doc_id": "KB-FIM-LINUX",
        "title": "Linux SSH Intrusion & File Integrity Modification (T1078 / T1098)",
        "category": "endpoint",
        "techniques": ["T1078", "T1098", "T1548.003"],
        "spl_query": 'index=linux sourcetype="linux_secure" ("Failed password" OR "Accepted password" OR "sudo:") | stats count by host, user, src_ip',
        "guidance": "Inspect /etc/passwd, /etc/sudoers, and authorized_keys changes via FIM alerts (EventCode 4663 / syscheck); lock unauthorized SSH keys and isolate affected Linux server.",
    },
    {
        "doc_id": "KB-OWASP-LLM01",
        "title": "OWASP LLM01: Prompt Injection & Jailbreak ('Prison Break') Defense",
        "category": "ai_security",
        "techniques": ["AML.T0051", "AML.T0054"],
        "spl_query": 'index=sentinelai (action="PROMPT_JAILBREAK_BLOCKED" OR prompt_injection_flagged=true) | stats count by actor, target',
        "guidance": "Detect direct/indirect prompt injection, DAN/prison-break persona overrides, Unicode homoglyph smuggling, and Base64-encoded instructions. Frame untrusted logs inside strict XML delimiters, refuse policy-bypass prompts before LLM invocation, and never expose raw system prompts.",
    },
    {
        "doc_id": "KB-AI-RAG-SEC",
        "title": "OWASP LLM02/LLM08: RAG Poisoning, Cross-Tenant Isolation & Secret Redaction",
        "category": "ai_security",
        "techniques": ["AML.T0020", "AML.T0048"],
        "spl_query": 'index=sentinelai action="AI_*" redactions>0 | table timestamp, actor, target, details',
        "guidance": "Enforce tenant_id authorization prior to RAG retrieval to prevent cross-tenant leakage. Maintain an immutable signed internal knowledge base (preventing untrusted log entries from entering RAG embeddings), strip delimiter tags, and redact Bearer tokens, API keys, and PII before outbound LLM calls.",
    },
    {
        "doc_id": "KB-AI-AGENCY",
        "title": "OWASP LLM06: Excessive Agency, Tool Sandboxing & Human-in-the-Loop",
        "category": "ai_security",
        "techniques": ["AML.T0040"],
        "spl_query": 'index=sentinelai (action="HUMAN_PLAYBOOK_APPROVED" OR action="DEVICE_ISOLATE") | table timestamp, actor, target, result',
        "guidance": "AI cybersecurity agents must operate strictly in READ-ONLY mode with an allowlisted toolset. High-impact actions (host isolation, IAM lockdown, rule deletion, playbook execution) must be rejected if requested by an LLM output and gated behind RBAC human confirmation.",
    },
]


def sanitize_untrusted_log(raw_log: Any, redact_pii: bool = True) -> dict[str, Any]:
    """Scan, redact secrets/PII, and frame untrusted security logs cleanly."""
    raw_str = raw_log if isinstance(raw_log, str) else json.dumps(raw_log)
    flags = [p.pattern for p in INJECTION_PATTERNS if p.search(raw_str)]
    safe_excerpt = raw_str[:3000].replace("```", "'''")
    # Prevent tag-escape prompt injection out of <UNTRUSTED_LOG_EVIDENCE>
    safe_excerpt = re.sub(r"</?UNTRUSTED_LOG_EVIDENCE>", "[TAG_STRIPPED]", safe_excerpt, flags=re.IGNORECASE)
    redacted_count = 0
    if redact_pii:
        safe_excerpt, redacted_count = redact_secrets_and_pii(safe_excerpt)
    return {
        "prompt_injection_detected": bool(flags),
        "matched_patterns": len(flags),
        "redacted_secrets_count": redacted_count,
        "sanitized_untrusted_payload": f"<UNTRUSTED_LOG_EVIDENCE>\n{safe_excerpt}\n</UNTRUSTED_LOG_EVIDENCE>",
    }


def add_rag_document(
    conn: Any,
    title: str,
    category: str,
    guidance: str,
    techniques: list[str] | None = None,
    spl_query: str = "",
    tenant_id: str = "all",
    actor: str = "Security Engineer",
) -> dict[str, Any]:
    """Validate against prompt injection/poisoning and store a tenant-scoped IR knowledge doc."""
    guard = sanitize_untrusted_log(f"{title}\n{guidance}\n{spl_query}", redact_pii=True)
    if guard["prompt_injection_detected"]:
        record_audit(conn, actor, "RAG_POISONING_BLOCKED", title[:60], "Rejected adversarial RAG document upload", result="denied", tenant_id=tenant_id)
        raise ValueError("Document rejected by RAG poisoning guardrail (prompt-injection pattern detected).")

    doc_id = f"KB-CUST-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now()
    techs = [str(t).strip() for t in (techniques or []) if str(t).strip()][:12]
    conn.execute(
        """
        INSERT INTO rag_documents (id, tenant_id, title, category, techniques_json, spl_query, guidance, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (doc_id, tenant_id or "all", title.strip()[:140], category.strip()[:40], json.dumps(techs), spl_query.strip()[:800], guidance.strip()[:3000], actor, now),
    )
    record_audit(conn, actor, "RAG_DOCUMENT_ADDED", doc_id, f"title={title[:60]}, tenant={tenant_id}", tenant_id=tenant_id or "all")
    return {
        "doc_id": doc_id,
        "tenant_id": tenant_id or "all",
        "title": title.strip()[:140],
        "category": category.strip()[:40],
        "techniques": techs,
        "spl_query": spl_query.strip()[:800],
        "guidance": guidance.strip()[:3000],
        "created_at": now,
    }


def list_rag_documents(conn: Any, tenant_id: str = "") -> list[dict[str, Any]]:
    docs = [dict(d, tenant_id="all", source="builtin") for d in SECURITY_KB]
    try:
        if tenant_id and tenant_id != "all":
            rows = conn.execute(
                "SELECT * FROM rag_documents WHERE tenant_id IN (?, 'all') ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM rag_documents ORDER BY created_at DESC").fetchall()
        for r in rows:
            docs.append(
                {
                    "doc_id": r["id"],
                    "tenant_id": r["tenant_id"],
                    "title": r["title"],
                    "category": r["category"],
                    "techniques": json_loads(r["techniques_json"], []),
                    "spl_query": r["spl_query"],
                    "guidance": r["guidance"],
                    "source": "custom",
                    "created_at": r["created_at"],
                }
            )
    except Exception:
        pass
    return docs


def _vector_cosine_scores(query: str, corpus: list[str]) -> list[float]:
    if not query.strip() or not corpus:
        return [0.0] * len(corpus)
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.metrics.pairwise import cosine_similarity

        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True)
        mat = vec.fit_transform(corpus + [query])
        sims = cosine_similarity(mat[-1], mat[:-1]).flatten()
        return [float(x) for x in sims]
    except Exception:
        # Pure-Python BM25-style TF-IDF fallback
        q_toks = re.findall(r"[a-z0-9_.-]{2,}", query.lower())
        if not q_toks:
            return [0.0] * len(corpus)
        n_docs = len(corpus)
        doc_toks = [re.findall(r"[a-z0-9_.-]{2,}", d.lower()) for d in corpus]
        scores: list[float] = []
        for toks in doc_toks:
            if not toks:
                scores.append(0.0)
                continue
            sc = 0.0
            for qt in set(q_toks):
                df = sum(1 for dt in doc_toks if qt in dt)
                idf = math.log((n_docs + 1.0) / (df + 0.5)) + 1.0
                tf = toks.count(qt) / max(1, len(toks))
                sc += tf * idf
            scores.append(sc)
        return scores


def retrieve_context(
    techniques: list[str] | None = None,
    category: str = "",
    query_text: str = "",
    top_k: int = 3,
    conn: Any = None,
    tenant_id: str = "all",
) -> list[dict[str, Any]]:
    """Hybrid BM25 + vector cosine similarity + MITRE metadata RAG retrieval."""
    docs = list_rag_documents(conn, tenant_id=tenant_id) if conn is not None else list(SECURITY_KB)
    tech_set = set(techniques or [])
    q_tokens = set(re.findall(r"[a-z0-9_.-]{3,}", query_text.lower()))
    corpus = [
        f"{d['title']} {d['category']} {' '.join(d.get('techniques', []))} {d['guidance']} {d.get('spl_query', '')}"
        for d in docs
    ]
    vec_query = f"{category} {' '.join(tech_set)} {query_text}".strip()
    vec_scores = _vector_cosine_scores(vec_query, corpus)

    scored: list[tuple[float, dict[str, Any]]] = []
    for doc, vsim in zip(docs, vec_scores):
        score = float(vsim) * 10.0
        if category and doc.get("category") == category:
            score += 4.0
        score += 5.0 * len(tech_set & set(doc.get("techniques", [])))
        doc_tokens = set(re.findall(r"[a-z0-9_.-]{3,}", (doc["title"] + " " + doc["guidance"]).lower()))
        score += 0.6 * len(q_tokens & doc_tokens)
        if doc["doc_id"] == "KB-OWASP-LLM01":
            score += 0.5
        enriched = dict(doc)
        enriched["retrieval_score"] = round(score, 3)
        scored.append((score, enriched))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [doc for _sc, doc in scored[:top_k]]
