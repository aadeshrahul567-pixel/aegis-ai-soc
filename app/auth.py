from __future__ import annotations

import os
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException

from app.db import record_audit, utc_now
from app.security import (
    build_mfa_uri,
    decrypt_secret,
    encrypt_secret,
    generate_mfa_secret,
    generate_token,
    hash_password,
    sha256_hex,
    validate_password_strength,
    verify_password,
    verify_totp,
)

VALID_ROLES = ("admin", "security_engineer", "soc_analyst", "viewer")
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 15
SESSION_HOURS = 12


@dataclass
class UserContext:
    id: str
    email: str
    display_name: str
    role: str
    tenant_id: str
    mfa_enabled: bool
    csrf_token: str = ""
    auth_via: str = "cookie"


def _future_iso(hours: int = 0, minutes: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours, minutes=minutes)).isoformat()


def bootstrap_security(conn: sqlite3.Connection) -> None:
    now = utc_now()
    ucnt = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    if ucnt == 0:
        admin_email = os.environ.get("SENTINEL_ADMIN_EMAIL", "admin@sentinelai.local").strip().lower()
        admin_pw = os.environ.get("SENTINEL_ADMIN_PASSWORD", "").strip()
        generated = False
        if not admin_pw:
            admin_pw = f"Snt!{generate_token(12)}9a"
            generated = True
        pw_hash = hash_password(admin_pw)
        uid = f"USR-{uuid.uuid4().hex[:8].upper()}"
        conn.execute(
            """
            INSERT INTO users (id, email, display_name, password_hash, role, tenant_id, is_active, mfa_enabled, mfa_secret_enc, failed_attempts, locked_until, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'admin', 'all', 1, 0, '', 0, '', ?, ?)
            """,
            (uid, admin_email, "SentinelAI Admin", pw_hash, now, now),
        )
        record_audit(conn, "system", "ADMIN_BOOTSTRAPPED", admin_email, "Initial admin account created")
        if generated and os.environ.get("AEGIS_SKIP_DEMO_SEED") != "1":
            print(f"[SENTINEL_BOOTSTRAP] Initial Admin: {admin_email} (set SENTINEL_ADMIN_PASSWORD env var in production)")

    tcnt = conn.execute("SELECT COUNT(*) AS c FROM collector_tokens").fetchone()["c"]
    if tcnt == 0:
        raw_tok = os.environ.get("SENTINEL_COLLECTOR_TOKEN", "").strip() or f"stl_{generate_token(24)}"
        tid = f"TOK-{uuid.uuid4().hex[:8].upper()}"
        conn.execute(
            """
            INSERT INTO collector_tokens (id, name, tenant_id, token_hash, token_prefix, scope, is_active, created_by, last_used_at, created_at)
            VALUES (?, 'Default Endpoint & SIEM Collector', 'acme-corp', ?, ?, 'all', 1, 'system', '', ?)
            """,
            (tid, sha256_hex(raw_tok), raw_tok[:10], now),
        )
        record_audit(conn, "system", "COLLECTOR_TOKEN_CREATED", tid, "Initial scoped collector token registered")


def register_user(
    conn: sqlite3.Connection,
    email: str,
    display_name: str,
    password: str,
    tenant_id: str = "acme-corp",
) -> dict[str, Any]:
    clean_email = email.strip().lower()
    if "@" not in clean_email or len(clean_email) < 5:
        raise ValueError("Invalid email address.")
    validate_password_strength(password)
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
    if existing:
        raise ValueError("An account with this email already exists.")

    now = utc_now()
    uid = f"USR-{uuid.uuid4().hex[:8].upper()}"
    conn.execute(
        """
        INSERT INTO users (id, email, display_name, password_hash, role, tenant_id, is_active, mfa_enabled, mfa_secret_enc, failed_attempts, locked_until, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'viewer', ?, 1, 0, '', 0, '', ?, ?)
        """,
        (uid, clean_email, display_name.strip()[:80] or clean_email.split("@")[0], hash_password(password), tenant_id.strip() or "acme-corp", now, now),
    )
    record_audit(conn, clean_email, "USER_REGISTERED", uid, f"role=viewer, tenant={tenant_id}", tenant_id=tenant_id)
    return {"id": uid, "email": clean_email, "display_name": display_name, "role": "viewer", "tenant_id": tenant_id}


def authenticate_user(
    conn: sqlite3.Connection,
    email: str,
    password: str,
    totp_code: str = "",
    ip_address: str = "",
    user_agent: str = "",
) -> dict[str, Any]:
    clean_email = email.strip().lower()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
    now = utc_now()

    if not user:
        record_audit(conn, clean_email or "anonymous", "LOGIN_FAILED", "auth", f"unknown_user ip={ip_address}", result="denied")
        conn.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if not user["is_active"]:
        record_audit(conn, clean_email, "LOGIN_FAILED", user["id"], "account_disabled", result="denied", tenant_id=user["tenant_id"])
        conn.commit()
        raise HTTPException(status_code=403, detail="Account is disabled.")

    if user["locked_until"] and user["locked_until"] > now:
        record_audit(conn, clean_email, "LOGIN_BLOCKED_LOCKOUT", user["id"], f"ip={ip_address}", result="denied", tenant_id=user["tenant_id"])
        conn.commit()
        raise HTTPException(status_code=423, detail="Account temporarily locked due to repeated failed logins. Try again later.")

    if not verify_password(password, user["password_hash"]):
        attempts = int(user["failed_attempts"]) + 1
        locked_until = _future_iso(minutes=LOCKOUT_MINUTES) if attempts >= LOCKOUT_THRESHOLD else ""
        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
            (attempts, locked_until, now, user["id"]),
        )
        act = "ACCOUNT_LOCKED" if locked_until else "LOGIN_FAILED"
        record_audit(conn, clean_email, act, user["id"], f"attempts={attempts}, ip={ip_address}", result="denied", tenant_id=user["tenant_id"])
        conn.commit()
        if locked_until:
            raise HTTPException(status_code=423, detail=f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.")
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if user["mfa_enabled"]:
        secret = decrypt_secret(user["mfa_secret_enc"])
        if not verify_totp(secret, totp_code):
            record_audit(conn, clean_email, "MFA_FAILED", user["id"], f"ip={ip_address}", result="denied", tenant_id=user["tenant_id"])
            conn.commit()
            raise HTTPException(status_code=401, detail="Valid 6-digit MFA code required.")

    raw_session = generate_token(32)
    csrf_tok = generate_token(24)
    expires_at = _future_iso(hours=SESSION_HOURS)
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = '', updated_at = ? WHERE id = ?",
        (now, user["id"]),
    )
    conn.execute(
        """
        INSERT INTO sessions (token_hash, user_id, csrf_token, ip_address, user_agent, expires_at, revoked, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (sha256_hex(raw_session), user["id"], csrf_tok, ip_address[:64], user_agent[:180], expires_at, now),
    )
    record_audit(conn, clean_email, "LOGIN_SUCCESS", user["id"], f"role={user['role']}, ip={ip_address}", tenant_id=user["tenant_id"])
    return {
        "session_token": raw_session,
        "csrf_token": csrf_tok,
        "expires_at": expires_at,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "display_name": user["display_name"],
            "role": user["role"],
            "tenant_id": user["tenant_id"],
            "mfa_enabled": bool(user["mfa_enabled"]),
        },
    }


def resolve_session_user(conn: sqlite3.Connection, raw_token: str, auth_via: str = "cookie") -> UserContext | None:
    if not raw_token:
        return None
    row = conn.execute(
        """
        SELECT s.*, u.email, u.display_name, u.role, u.tenant_id, u.is_active, u.mfa_enabled
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (sha256_hex(raw_token),),
    ).fetchone()
    if not row:
        return None
    if row["revoked"] or not row["is_active"] or row["expires_at"] <= utc_now():
        return None
    return UserContext(
        id=row["user_id"],
        email=row["email"],
        display_name=row["display_name"],
        role=row["role"],
        tenant_id=row["tenant_id"],
        mfa_enabled=bool(row["mfa_enabled"]),
        csrf_token=row["csrf_token"],
        auth_via=auth_via,
    )


def revoke_session(conn: sqlite3.Connection, raw_token: str, actor: str = "user") -> None:
    if not raw_token:
        return
    conn.execute("UPDATE sessions SET revoked = 1 WHERE token_hash = ?", (sha256_hex(raw_token),))
    record_audit(conn, actor, "SESSION_REVOKED", "session", "User logged out or session revoked")


def setup_mfa(conn: sqlite3.Connection, user: UserContext) -> dict[str, Any]:
    secret = generate_mfa_secret()
    conn.execute(
        "UPDATE users SET mfa_secret_enc = ?, updated_at = ? WHERE id = ?",
        (encrypt_secret(secret), utc_now(), user.id),
    )
    record_audit(conn, user.email, "MFA_SETUP_INITIATED", user.id, "TOTP secret generated", tenant_id=user.tenant_id)
    return {"secret": secret, "otpauth_uri": build_mfa_uri(secret, user.email)}


def enable_mfa(conn: sqlite3.Connection, user: UserContext, code: str) -> dict[str, Any]:
    row = conn.execute("SELECT mfa_secret_enc FROM users WHERE id = ?", (user.id,)).fetchone()
    secret = decrypt_secret(row["mfa_secret_enc"]) if row else ""
    if not secret or not verify_totp(secret, code):
        record_audit(conn, user.email, "MFA_ENABLE_FAILED", user.id, "Invalid verification code", result="denied", tenant_id=user.tenant_id)
        conn.commit()
        raise HTTPException(status_code=400, detail="Invalid TOTP verification code.")
    conn.execute("UPDATE users SET mfa_enabled = 1, updated_at = ? WHERE id = ?", (utc_now(), user.id))
    record_audit(conn, user.email, "MFA_ENABLED", user.id, "TOTP MFA activated", tenant_id=user.tenant_id)
    return {"mfa_enabled": True}


def request_password_reset(conn: sqlite3.Connection, email: str) -> dict[str, Any]:
    clean_email = email.strip().lower()
    user = conn.execute("SELECT id, tenant_id FROM users WHERE email = ?", (clean_email,)).fetchone()
    if not user:
        record_audit(conn, clean_email or "anonymous", "PASSWORD_RESET_REQUESTED", "unknown", "Non-existent email requested")
        return {"status": "if_exists_reset_created"}
    raw_reset = generate_token(24)
    conn.execute(
        "INSERT INTO password_resets (token_hash, user_id, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
        (sha256_hex(raw_reset), user["id"], _future_iso(minutes=15), utc_now()),
    )
    record_audit(conn, clean_email, "PASSWORD_RESET_REQUESTED", user["id"], "15m reset token issued", tenant_id=user["tenant_id"])
    out: dict[str, Any] = {"status": "if_exists_reset_created"}
    if os.environ.get("SENTINEL_ENV", "").lower() != "production":
        out["dev_reset_token"] = raw_reset
    return out


def confirm_password_reset(conn: sqlite3.Connection, reset_token: str, new_password: str) -> dict[str, Any]:
    validate_password_strength(new_password)
    row = conn.execute("SELECT * FROM password_resets WHERE token_hash = ?", (sha256_hex(reset_token),)).fetchone()
    now = utc_now()
    if not row or row["used"] or row["expires_at"] <= now:
        record_audit(conn, "anonymous", "PASSWORD_RESET_FAILED", "token", "Invalid or expired reset token", result="denied")
        conn.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired password reset token.")
    conn.execute("UPDATE password_resets SET used = 1 WHERE token_hash = ?", (row["token_hash"],))
    conn.execute(
        "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = '', updated_at = ? WHERE id = ?",
        (hash_password(new_password), now, row["user_id"]),
    )
    conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["user_id"],))
    record_audit(conn, row["user_id"], "PASSWORD_RESET_COMPLETED", row["user_id"], "Password changed and active sessions revoked")
    return {"status": "password_reset_complete"}


def create_collector_token(conn: sqlite3.Connection, name: str, tenant_id: str, scope: str, actor: str) -> dict[str, Any]:
    raw_tok = f"stl_{generate_token(24)}"
    tid = f"TOK-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now()
    conn.execute(
        """
        INSERT INTO collector_tokens (id, name, tenant_id, token_hash, token_prefix, scope, is_active, created_by, last_used_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?, '', ?)
        """,
        (tid, name.strip()[:80], tenant_id.strip() or "acme-corp", sha256_hex(raw_tok), raw_tok[:10], scope, actor, now),
    )
    record_audit(conn, actor, "COLLECTOR_TOKEN_CREATED", tid, f"name={name}, scope={scope}, tenant={tenant_id}", tenant_id=tenant_id)
    return {"id": tid, "name": name, "tenant_id": tenant_id, "scope": scope, "token": raw_tok, "token_prefix": raw_tok[:10], "created_at": now}


def verify_collector_token(conn: sqlite3.Connection, raw_token: str, required_scope: str) -> dict[str, Any]:
    if not raw_token:
        raise HTTPException(status_code=401, detail="Collector token required (X-Collector-Token or Bearer).")
    row = conn.execute(
        "SELECT * FROM collector_tokens WHERE token_hash = ? AND is_active = 1",
        (sha256_hex(raw_token.strip()),),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid or revoked collector token.")
    if row["scope"] not in ("all", required_scope):
        raise HTTPException(status_code=403, detail=f"Collector token scope '{row['scope']}' cannot access '{required_scope}'.")
    conn.execute("UPDATE collector_tokens SET last_used_at = ? WHERE id = ?", (utc_now(), row["id"]))
    return dict(row)


def enforce_tenant(user: UserContext, requested_tenant: str = "") -> str:
    req = (requested_tenant or "").strip()
    if user.role == "admin" and user.tenant_id == "all":
        return req
    if not req:
        return user.tenant_id
    if req != user.tenant_id:
        raise HTTPException(status_code=403, detail="Cross-tenant access denied.")
    return user.tenant_id


def check_role(user: UserContext, allowed_roles: tuple[str, ...]) -> None:
    if user.role not in allowed_roles:
        raise HTTPException(status_code=403, detail=f"Role '{user.role}' lacks permission for this action.")
