from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "aegis_soc.db"


def get_db_path() -> Path:
    env_path = os.environ.get("AEGIS_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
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
                status TEXT NOT NULL DEFAULT 'open',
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
            """
        )

        # Safe migrations for pre-existing DB files
        _ensure_column(conn, "alerts", "tenant_id", "TEXT NOT NULL DEFAULT 'acme-corp'")
        _ensure_column(conn, "alerts", "ml_anomaly_score", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "alerts", "ml_factors_json", "TEXT NOT NULL DEFAULT '[]'")
        _ensure_column(conn, "alerts", "prompt_injection_flagged", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "incidents", "tenant_id", "TEXT NOT NULL DEFAULT 'acme-corp'")
        _ensure_column(conn, "incidents", "ml_peak_score", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "playbook_runs", "approval_status", "TEXT NOT NULL DEFAULT 'approved'")
        _ensure_column(conn, "playbook_runs", "approved_by", "TEXT NOT NULL DEFAULT 'SOC Analyst'")

        # Ensure default LLM config exists
        row = conn.execute("SELECT id FROM llm_config WHERE id = 1").fetchone()
        if not row:
            conn.execute(
                """
                INSERT INTO llm_config (id, provider, model, endpoint_url, api_key, updated_at)
                VALUES (1, 'local_fallback', 'sentinelai-analyst-v2', '', '', ?)
                """,
                (utc_now(),),
            )

        # Ensure default Splunk config exists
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
                    0,
                    '',
                    ?
                )
                """,
                (utc_now(),),
            )


def record_audit(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    target: str,
    details: str,
) -> None:
    import uuid

    conn.execute(
        """
        INSERT INTO audit_logs (id, actor, action, target, details, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (f"AUD-{uuid.uuid4().hex[:8].upper()}", actor, action, target, details, utc_now()),
    )


def json_loads(val: str | None, default: Any) -> Any:
    if not val:
        return default
    try:
        return json.loads(val)
    except json.JSONDecodeError:
        return default
