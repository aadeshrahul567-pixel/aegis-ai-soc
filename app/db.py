from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.security import redact_secrets_and_pii, sha256_hex

_REQUEST_ID_CTX: ContextVar[str] = ContextVar("sentinel_request_id", default="")


def set_request_id(req_id: str) -> Any:
    return _REQUEST_ID_CTX.set(req_id)


def reset_request_id(token: Any) -> None:
    _REQUEST_ID_CTX.reset(token)


def get_request_id() -> str:
    return _REQUEST_ID_CTX.get()

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "aegis_soc.db"


def get_database_url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def is_postgres_enabled() -> bool:
    url = get_database_url().lower()
    return url.startswith("postgresql://") or url.startswith("postgres://")


def get_db_path() -> Path:
    env_path = os.environ.get("AEGIS_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sqlite_to_pg_sql(sql: str) -> str:
    """Convert SQLite-style '?' bind placeholders outside quotes to PostgreSQL '%s'."""
    out: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class PostgresCursorAdapter:
    def __init__(self, cursor: Any, rowcount: int = 0) -> None:
        self._cursor = cursor
        self.rowcount = rowcount

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> list[Any]:
        return list(self._cursor.fetchall())


class PostgresConnectionAdapter:
    """DB-API wrapper giving psycopg connections a sqlite3-compatible API + RLS tenant setting."""

    dialect = "postgresql"

    def __init__(self, raw_conn: Any, tenant_scope: str = "") -> None:
        self._conn = raw_conn
        if tenant_scope:
            with self._conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant', %s, true)", (tenant_scope,))

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> PostgresCursorAdapter:
        pg_sql = _sqlite_to_pg_sql(sql)
        cur = self._conn.cursor()
        cur.execute(pg_sql, tuple(params) if params else ())
        return PostgresCursorAdapter(cur, rowcount=getattr(cur, "rowcount", 0))

    def executescript(self, script: str) -> None:
        for stmt in script.split(";"):
            cleaned = stmt.strip()
            if not cleaned:
                continue
            with self._conn.cursor() as cur:
                cur.execute(cleaned)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def _open_postgres_connection(dsn: str, tenant_scope: str = "") -> PostgresConnectionAdapter:
    try:
        import psycopg  # type: ignore[import-not-found]
        from psycopg.rows import dict_row  # type: ignore[import-not-found]

        raw_conn = psycopg.connect(dsn, row_factory=dict_row)
        return PostgresConnectionAdapter(raw_conn, tenant_scope=tenant_scope)
    except ImportError as exc:
        raise RuntimeError(
            "DATABASE_URL targets PostgreSQL, but 'psycopg' is not installed. "
            "Install psycopg[binary] (e.g. pip install 'psycopg[binary]>=3.2') or unset DATABASE_URL to use SQLite."
        ) from exc


@contextmanager
def get_conn(tenant_scope: str = "") -> Iterator[Any]:
    if is_postgres_enabled():
        conn = _open_postgres_connection(get_database_url(), tenant_scope=tenant_scope)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return

    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: Any, table: str, column: str, ddl: str) -> None:
    if getattr(conn, "dialect", "sqlite") == "postgresql":
        conn.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {ddl}")
        return
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                title TEXT NOT NULL,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                ml_anomaly_score INTEGER NOT NULL DEFAULT 0,
                ml_factors_json TEXT NOT NULL DEFAULT '[]',
                prompt_injection_flagged INTEGER NOT NULL DEFAULT 0,
                src_ip TEXT NOT NULL DEFAULT '',
                dst_ip TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT '',
                rule_name TEXT NOT NULL DEFAULT 'SentinelAI Behavioral Rule',
                assigned_analyst TEXT NOT NULL DEFAULT 'Unassigned',
                status TEXT NOT NULL DEFAULT 'open',
                scenario_id TEXT,
                raw_log_json TEXT NOT NULL,
                entities_json TEXT NOT NULL,
                ioc_matches_json TEXT NOT NULL,
                mitre_tactics_json TEXT NOT NULL,
                mitre_techniques_json TEXT NOT NULL,
                detection_reasons_json TEXT NOT NULL,
                ai_triage_summary TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                ml_peak_score INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'new',
                owner TEXT NOT NULL DEFAULT 'Tier-3 SOC Lead',
                analyst_notes_json TEXT NOT NULL DEFAULT '[]',
                scenario_id TEXT,
                entities_json TEXT NOT NULL,
                mitre_chain_json TEXT NOT NULL,
                ai_brief_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incident_alerts (
                incident_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, alert_id),
                FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS iocs (
                indicator TEXT PRIMARY KEY,
                ioc_type TEXT NOT NULL,
                threat_level TEXT NOT NULL,
                confidence INTEGER NOT NULL,
                source_feed TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                mitre_techniques_json TEXT NOT NULL,
                description TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS detection_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                spl_query TEXT NOT NULL,
                mitre_techniques_json TEXT NOT NULL,
                description TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                hit_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS playbooks (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                trigger_category TEXT NOT NULL,
                description TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                auto_execute INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS playbook_runs (
                id TEXT PRIMARY KEY,
                playbook_id TEXT NOT NULL,
                playbook_name TEXT NOT NULL,
                incident_id TEXT,
                alert_id TEXT,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                approval_status TEXT NOT NULL DEFAULT 'approved',
                approved_by TEXT NOT NULL DEFAULT 'SOC Analyst',
                steps_log_json TEXT NOT NULL,
                executed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS entity_states (
                entity_key TEXT PRIMARY KEY,
                entity_type TEXT NOT NULL,
                display_name TEXT NOT NULL,
                status TEXT NOT NULL,
                details_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS llm_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                endpoint_url TEXT NOT NULL,
                api_key TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS splunk_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                mode TEXT NOT NULL DEFAULT 'simulated',
                base_url TEXT NOT NULL,
                default_index TEXT NOT NULL,
                spl_query TEXT NOT NULL,
                verify_ssl INTEGER NOT NULL DEFAULT 0,
                api_token TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sentinel_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                mode TEXT NOT NULL DEFAULT 'simulated',
                azure_tenant_id TEXT NOT NULL DEFAULT '',
                client_id TEXT NOT NULL DEFAULT '',
                workspace_id TEXT NOT NULL DEFAULT '',
                kql_query TEXT NOT NULL,
                client_secret TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS endpoint_agents (
                agent_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os_type TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                agent_version TEXT NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                events_received INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'online',
                last_seen TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                is_active INTEGER NOT NULL DEFAULT 1,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                mfa_secret_enc TEXT NOT NULL DEFAULT '',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                csrf_token TEXT NOT NULL,
                ip_address TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS collector_tokens (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                token_hash TEXT UNIQUE NOT NULL,
                token_prefix TEXT NOT NULL,
                scope TEXT NOT NULL DEFAULT 'all',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_by TEXT NOT NULL DEFAULT 'system',
                last_used_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rag_documents (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'all',
                title TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'general',
                techniques_json TEXT NOT NULL DEFAULT '[]',
                spl_query TEXT NOT NULL DEFAULT '',
                guidance TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT 'system',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                indicator TEXT NOT NULL,
                provider TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence INTEGER NOT NULL DEFAULT 50,
                payload_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                PRIMARY KEY (indicator, provider)
            );

            CREATE TABLE IF NOT EXISTS llm_usage_logs (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'all',
                actor TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                latency_ms INTEGER NOT NULL DEFAULT 0,
                grounding_ok INTEGER NOT NULL DEFAULT 1,
                fallback_used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS soar_integrations (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                webhook_url TEXT NOT NULL DEFAULT '',
                auth_token_enc TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ml_evaluations (
                id TEXT PRIMARY KEY,
                model_version TEXT NOT NULL,
                dataset_size INTEGER NOT NULL,
                precision_score REAL NOT NULL,
                recall_score REAL NOT NULL,
                f1_score REAL NOT NULL,
                roc_auc REAL NOT NULL,
                pr_auc REAL NOT NULL,
                fpr REAL NOT NULL,
                threshold REAL NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                evaluated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ti_provider_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                virustotal_api_key_enc TEXT NOT NULL DEFAULT '',
                urlscan_api_key_enc TEXT NOT NULL DEFAULT '',
                abuseipdb_api_key_enc TEXT NOT NULL DEFAULT '',
                otx_api_key_enc TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS indicator_history (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                indicator TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                source_provider TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL,
                observed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_integrity_baselines (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT 'acme-corp',
                file_path_or_name TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                signer_subject TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'trusted',
                last_checked_sha256 TEXT NOT NULL DEFAULT '',
                integrity_state TEXT NOT NULL DEFAULT 'verified',
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_tenant_created ON alerts(tenant_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_incidents_tenant_risk ON incidents(tenant_id, risk_score DESC);
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked);
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_rag_tenant ON rag_documents(tenant_id, category);
            CREATE INDEX IF NOT EXISTS idx_llm_usage_ts ON llm_usage_logs(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_ind_hist_lookup ON indicator_history(indicator, observed_at DESC);
            CREATE INDEX IF NOT EXISTS idx_fim_tenant ON file_integrity_baselines(tenant_id, updated_at DESC);
            """
        )

        # Safe migrations for pre-existing DB files
        _ensure_column(conn, "alerts", "tenant_id", "TEXT NOT NULL DEFAULT 'acme-corp'")
        _ensure_column(conn, "alerts", "ml_anomaly_score", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "alerts", "ml_factors_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "alerts", "prompt_injection_flagged", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "alerts", "src_ip", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "alerts", "dst_ip", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "alerts", "hostname", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "alerts", "rule_name", "TEXT NOT NULL DEFAULT 'SentinelAI Behavioral Rule'")
        _ensure_column(conn, "alerts", "assigned_analyst", "TEXT NOT NULL DEFAULT 'Unassigned'")
        _ensure_column(conn, "incidents", "tenant_id", "TEXT NOT NULL DEFAULT 'acme-corp'")
        _ensure_column(conn, "incidents", "ml_peak_score", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "incidents", "owner", "TEXT NOT NULL DEFAULT 'Tier-3 SOC Lead'")
        _ensure_column(conn, "incidents", "analyst_notes_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "playbook_runs", "approval_status", "TEXT NOT NULL DEFAULT 'approved'")
        _ensure_column(conn, "playbook_runs", "approved_by", "TEXT NOT NULL DEFAULT 'SOC Analyst'")
        _ensure_column(conn, "audit_logs", "result", "TEXT NOT NULL DEFAULT 'success'")
        _ensure_column(conn, "audit_logs", "request_id", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "audit_logs", "tenant_id", "TEXT NOT NULL DEFAULT 'all'")
        _ensure_column(conn, "audit_logs", "prev_hash", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "audit_logs", "entry_hash", "TEXT NOT NULL DEFAULT ''")

        row = conn.execute("SELECT id FROM llm_config WHERE id = 1").fetchone()
        if not row:
            conn.execute(
                """
                INSERT INTO llm_config (id, provider, model, endpoint_url, api_key, updated_at)
                VALUES (1, 'local_fallback', 'sentinelai-analyst-v2', '', '', ?)
                """,
                (utc_now(),),
            )

        srow = conn.execute("SELECT id FROM splunk_config WHERE id = 1").fetchone()
        if not srow:
            conn.execute(
                """
                INSERT INTO splunk_config (id, mode, base_url, default_index, spl_query, verify_ssl, api_token, updated_at)
                VALUES (
                    1,
                    'simulated',
                    'https://splunk.corp.local:8089',
                    'security',
                    'search index=security OR index=endpoint (EventCode=4625 OR EventCode=4624 OR EventCode=4688 OR "sudo") | head 10',
                    1,
                    '',
                    ?
                )
                """,
                (utc_now(),),
            )

        msrow = conn.execute("SELECT id FROM sentinel_config WHERE id = 1").fetchone()
        if not msrow:
            conn.execute(
                """
                INSERT INTO sentinel_config (id, mode, azure_tenant_id, client_id, workspace_id, kql_query, client_secret, updated_at)
                VALUES (1, 'simulated', '', '', '', 'SecurityAlert | union SecurityEvent | take 20', '', ?)
                """,
                (utc_now(),),
            )

        tirow = conn.execute("SELECT id FROM ti_provider_config WHERE id = 1").fetchone()
        if not tirow:
            conn.execute(
                """
                INSERT INTO ti_provider_config (id, virustotal_api_key_enc, urlscan_api_key_enc, abuseipdb_api_key_enc, otx_api_key_enc, updated_at)
                VALUES (1, '', '', '', '', ?)
                """,
                (utc_now(),),
            )

        seed_detection_rules(conn)


SEED_DETECTION_RULES: list[dict[str, Any]] = [
    {
        "id": "RULE-SPL-001",
        "name": "High-Velocity Credential Stuffing / Brute Force",
        "category": "identity",
        "severity": "high",
        "spl_query": 'index=security (sourcetype="WinEventLog:Security" EventCode=4625 OR sourcetype="okta:im2") | stats count by user, src_ip | where count >= 20',
        "mitre_techniques": ["T1110.004"],
        "description": "Detects 20+ failed logins within a short window across Windows Security or Okta IdP telemetry.",
    },
    {
        "id": "RULE-SPL-002",
        "name": "Impossible Travel & MFA Fatigue Bypass",
        "category": "identity",
        "severity": "critical",
        "spl_query": 'index=security (EventCode=4624 OR event_type="user.session.start") geo_distance_km>2000 travel_minutes<60',
        "mitre_techniques": ["T1078", "T1621"],
        "description": "Flags successful authentication from geographically distant IP after rapid MFA push bursts.",
    },
    {
        "id": "RULE-SPL-003",
        "name": "Office-Spawned Encoded PowerShell Execution",
        "category": "endpoint",
        "severity": "critical",
        "spl_query": 'index=endpoint sourcetype="WinEventLog:Security" EventCode=4688 ParentImage="*winword.exe" CommandLine="*-enc*"',
        "mitre_techniques": ["T1566.001", "T1059.001"],
        "description": "Detects obfuscated PowerShell payloads launched from Microsoft Office parent processes.",
    },
    {
        "id": "RULE-SPL-004",
        "name": "LSASS Process Memory Access (Credential Dumping)",
        "category": "endpoint",
        "severity": "critical",
        "spl_query": 'index=endpoint (EventCode=10 TargetImage="*lsass.exe" OR process="*procdump*")',
        "mitre_techniques": ["T1003.001"],
        "description": "Detects credential dumping tools accessing lsass.exe memory space.",
    },
    {
        "id": "RULE-SPL-005",
        "name": "Shadow Copy Deletion (Ransomware Staging)",
        "category": "endpoint",
        "severity": "critical",
        "spl_query": 'index=endpoint (CommandLine="*vssadmin*delete*shadows*" OR EventCode=4663)',
        "mitre_techniques": ["T1490", "T1486"],
        "description": "Identifies Volume Shadow Copy deletion and unauthorized FIM modifications ahead of encryption.",
    },
    {
        "id": "RULE-SPL-006",
        "name": "AWS IAM Policy Escalation & Cross-Role Pivot",
        "category": "cloud",
        "severity": "critical",
        "spl_query": 'index=cloud sourcetype="aws:cloudtrail" (eventName=AttachUserPolicy OR eventName=CreatePolicyVersion OR eventName=AssumeRole)',
        "mitre_techniques": ["T1098.001", "T1484"],
        "description": "Detects attachment of AdministratorAccess or anomalous cross-account role assumptions.",
    },
    {
        "id": "RULE-SPL-007",
        "name": "Bulk Cloud Storage Exfiltration (S3 GetObject)",
        "category": "cloud",
        "severity": "high",
        "spl_query": 'index=cloud sourcetype="aws:cloudtrail" eventName=GetObject | stats count by iam_user, s3_bucket | where count > 50',
        "mitre_techniques": ["T1530"],
        "description": "Alerts on abnormal bulk object downloads from sensitive production S3 buckets.",
    },
    {
        "id": "RULE-SPL-008",
        "name": "Supply-Chain Postinstall & Low-Jitter C2 Beaconing",
        "category": "network_appsec",
        "severity": "critical",
        "spl_query": 'index=network OR index=appsec (sourcetype="stream:dns" beacon_jitter_pct<10 OR event_type="package_postinstall_exec")',
        "mitre_techniques": ["T1195.002", "T1071.001", "T1041"],
        "description": "Detects trojanized package post-install scripts, .env secret harvesting, and low-jitter C2 beacons.",
    },
]


def seed_detection_rules(conn: sqlite3.Connection) -> None:
    for r in SEED_DETECTION_RULES:
        existing = conn.execute("SELECT id FROM detection_rules WHERE id = ?", (r["id"],)).fetchone()
        if not existing:
            conn.execute(
                """
                INSERT INTO detection_rules (id, name, category, severity, spl_query, mitre_techniques_json, description, enabled, hit_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0)
                """,
                (r["id"], r["name"], r["category"], r["severity"], r["spl_query"], json.dumps(r["mitre_techniques"]), r["description"]),
            )


def record_audit(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    target: str,
    details: str,
    result: str = "success",
    request_id: str = "",
    tenant_id: str = "all",
) -> None:
    import uuid

    ts = utc_now()
    rid = request_id or get_request_id() or f"req-{uuid.uuid4().hex[:8]}"
    safe_details, _ = redact_secrets_and_pii(details)
    safe_target, _ = redact_secrets_and_pii(target)
    prev_row = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1").fetchone()
    prev_hash = prev_row["entry_hash"] if prev_row else "GENESIS"
    payload = f"{prev_hash}|{ts}|{actor}|{action}|{safe_target}|{result}|{rid}|{tenant_id}|{safe_details}"
    entry_hash = sha256_hex(payload)
    conn.execute(
        """
        INSERT INTO audit_logs (id, actor, action, target, details, result, request_id, tenant_id, prev_hash, entry_hash, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (f"AUD-{uuid.uuid4().hex[:8].upper()}", actor, action, safe_target, safe_details, result, rid, tenant_id, prev_hash, entry_hash, ts),
    )


def verify_audit_chain(conn: Any) -> dict[str, Any]:
    order_col = "timestamp ASC, id ASC" if getattr(conn, "dialect", "sqlite") == "postgresql" else "rowid ASC"
    rows = conn.execute(f"SELECT * FROM audit_logs ORDER BY {order_col}").fetchall()
    prev_hash = "GENESIS"
    verified = 0
    for r in rows:
        expected = sha256_hex(
            f"{prev_hash}|{r['timestamp']}|{r['actor']}|{r['action']}|{r['target']}|{r['result']}|{r['request_id']}|{r['tenant_id']}|{r['details']}"
        )
        if r["entry_hash"] and r["entry_hash"] != expected:
            return {"intact": False, "checked": verified, "broken_id": r["id"]}
        prev_hash = r["entry_hash"] or expected
        verified += 1
    return {"intact": True, "checked": verified, "head_hash": prev_hash}


def generate_postgres_rls_ddl() -> str:
    """Return PostgreSQL DDL with Row-Level Security (RLS) policies for multi-tenant SaaS deployment."""
    return """
-- Restricted database application role (least privilege)
CREATE ROLE sentinel_app WITH LOGIN PASSWORD 'CHANGE_ME_STRONG_SECRET';
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE entity_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE endpoint_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE collector_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE rag_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_usage_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soar_integrations ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_alerts ON alerts
  USING (current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY tenant_isolation_incidents ON incidents
  USING (current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY tenant_isolation_agents ON endpoint_agents
  USING (current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY tenant_isolation_tokens ON collector_tokens
  USING (current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY tenant_isolation_rag ON rag_documents
  USING (tenant_id = 'all' OR current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY tenant_isolation_llm_usage ON llm_usage_logs
  USING (current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
CREATE POLICY tenant_isolation_soar ON soar_integrations
  USING (current_setting('app.current_tenant', true) = 'all' OR tenant_id = current_setting('app.current_tenant', true));
""".strip()


def json_loads(val: str | None, default: Any) -> Any:
    if not val:
        return default
    try:
        return json.loads(val)
    except json.JSONDecodeError:
        return default
