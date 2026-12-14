from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

_PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

_ENC_PREFIX = "enc:v1:"

_SECRET_PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b"), "[REDACTED_GEMINI_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)((?:password|passwd|secret|api_key|token|client_secret)\s*[:=]\s*['\"]?)([^'\",\s}]+)"), r"\1[REDACTED]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
]

_SPL_FORBIDDEN = re.compile(
    r"(?:^|\|\s*)(delete|outputlookup|outputcsv|outputtext|script|run|sendemail|collect|map|rest|dbxoutput|tscollect)\b",
    re.IGNORECASE,
)


def is_production_env() -> bool:
    return os.environ.get("SENTINEL_ENV", "").strip().lower() == "production"


def validate_production_config() -> None:
    """Fail closed at startup if critical production secrets are missing."""
    if not is_production_env():
        return
    master = os.environ.get("SENTINEL_MASTER_KEY", "").strip()
    allow_ephemeral = os.environ.get("ALLOW_EPHEMERAL_MASTER_KEY", "").strip() == "1"
    if not master and not allow_ephemeral:
        raise RuntimeError(
            "SENTINEL_MASTER_KEY is required when SENTINEL_ENV=production "
            "(or explicitly set ALLOW_EPHEMERAL_MASTER_KEY=1 only for transient smoke environments)."
        )
    if master and len(master) < 16:
        raise RuntimeError("SENTINEL_MASTER_KEY must be at least 16 characters in production.")


def _get_fernet() -> Fernet:
    raw_secret = os.environ.get("SENTINEL_MASTER_KEY", "").strip()
    if not raw_secret:
        if is_production_env() and os.environ.get("ALLOW_EPHEMERAL_MASTER_KEY", "").strip() != "1":
            raise RuntimeError("SENTINEL_MASTER_KEY is required in production.")
        key_file = Path(os.environ.get("AEGIS_DB_PATH", str(Path(__file__).resolve().parent.parent / "data" / "aegis_soc.db"))).parent / ".master.key"
        key_file.parent.mkdir(parents=True, exist_ok=True)
        if key_file.exists():
            raw_secret = key_file.read_text(encoding="utf-8").strip()
        else:
            raw_secret = secrets.token_urlsafe(32)
            key_file.write_text(raw_secret, encoding="utf-8")
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
    digest = hashlib.sha256(raw_secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    val = (plaintext or "").strip()
    if not val:
        return ""
    if val.startswith(_ENC_PREFIX):
        return val
    token = _get_fernet().encrypt(val.encode("utf-8")).decode("ascii")
    return f"{_ENC_PREFIX}{token}"


def decrypt_secret(stored: str) -> str:
    val = (stored or "").strip()
    if not val:
        return ""
    if not val.startswith(_ENC_PREFIX):
        return val
    payload = val[len(_ENC_PREFIX) :]
    try:
        return _get_fernet().decrypt(payload.encode("ascii")).decode("utf-8")
    except InvalidToken:
        return ""


def mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "***"
    return f"{val[:4]}...{val[-3:]}"


def hash_password(password: str) -> str:
    return _PH.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bool(_PH.verify(password_hash, password))
    except (VerifyMismatchError, InvalidHashError):
        return False


def validate_password_strength(password: str) -> None:
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValueError("Password must contain at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password must contain at least one special character.")


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def build_mfa_uri(secret: str, email: str, issuer: str = "SentinelAI SOC") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    cleaned = re.sub(r"\s+", "", code)
    if not cleaned.isdigit():
        return False
    return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))


def redact_secrets_and_pii(text: str) -> tuple[str, int]:
    if not text:
        return "", 0
    redacted = text
    count = 0
    for pattern, replacement in _SECRET_PII_PATTERNS:
        redacted, n = pattern.subn(replacement, redacted)
        count += n
    return redacted, count


def _is_forbidden_ip(ip_str: str, allow_private: bool) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    # Always block link-local cloud metadata ranges (169.254.0.0/16, fe80::/10) and unspecified 0.0.0.0
    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    if not allow_private and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
        return True
    return False


def validate_outbound_url(url: str, allow_private: bool | None = None, require_https_in_prod: bool = True) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Outbound URL cannot be empty.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are permitted.")
    if require_https_in_prod and is_production_env() and parsed.scheme != "https":
        raise ValueError("HTTPS is required for outbound connector URLs in production.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Outbound URL must include a valid hostname.")

    if allow_private is None:
        allow_private = os.environ.get("ALLOW_PRIVATE_CONNECTOR_HOSTS", "").strip() == "1"

    if host in ("metadata.google.internal", "metadata", "169.254.169.254"):
        raise ValueError("Access to cloud metadata endpoints is forbidden.")
    if not allow_private and host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        raise ValueError("Loopback connector URLs are blocked unless ALLOW_PRIVATE_CONNECTOR_HOSTS=1.")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host, allow_private=allow_private):
            raise ValueError(f"Target IP {host} is blocked by SSRF policy.")
        return cleaned
    except ValueError as exc:
        if "SSRF" in str(exc):
            raise

    # Best-effort DNS resolution check (ignores offline test hosts cleanly unless resolved to forbidden IP)
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        for info in infos:
            resolved_ip = info[4][0]
            if _is_forbidden_ip(resolved_ip, allow_private=allow_private):
                raise ValueError(f"Resolved IP {resolved_ip} for {host} is blocked by SSRF policy.")
    except socket.gaierror:
        pass
    return cleaned


def validate_spl_query(spl: str) -> str:
    cleaned = (spl or "").strip()
    if not cleaned:
        raise ValueError("SPL query cannot be empty.")
    if len(cleaned) > 1200:
        raise ValueError("SPL query exceeds maximum length of 1200 characters.")
    if _SPL_FORBIDDEN.search(cleaned):
        raise ValueError("Forbidden or mutating SPL command detected; only read-only search queries are permitted.")
    return cleaned


def safe_csv_cell(val: Any) -> str:
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    escaped = s.replace('"', '""')
    return f'"{escaped}"'


def safe_error_message(exc: Exception) -> str:
    msg = str(exc)
    msg = re.sub(r"\?key=[^&\s'\"]+", "?key=[REDACTED]", msg)
    msg, _ = redact_secrets_and_pii(msg)
    msg = re.sub(r"[A-Za-z]:\\[^\s'\"]+", "[PATH]", msg)
    msg = re.sub(r"/(?:app|usr|var|home|etc)/[^\s'\"]+", "[PATH]", msg)
    return msg[:240]


def _is_trusted_proxy(peer_ip: str) -> bool:
    if os.environ.get("TRUST_PROXY_HEADERS", "").strip() == "0":
        return False
    if os.environ.get("TRUST_PROXY_HEADERS", "").strip() == "1":
        return True
    try:
        ip_obj = ipaddress.ip_address(peer_ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return False


def resolve_client_ip(client_host: str, x_forwarded_for: str = "") -> str:
    """Resolve real client IP without blindly trusting spoofed X-Forwarded-For values."""
    peer = (client_host or "unknown").strip()
    if x_forwarded_for and _is_trusted_proxy(peer):
        for raw_hop in x_forwarded_for.split(","):
            hop = raw_hop.strip()
            try:
                ipaddress.ip_address(hop)
                return hop
            except ValueError:
                continue
    return peer or "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe bounded-memory in-memory sliding-window rate limiter."""

    def __init__(self, max_keys: int = 20000) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._max_keys = max(64, int(max_keys))
        self._ops = 0

    def _prune_stale_locked(self, cutoff: float) -> None:
        stale_keys = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
        for k in stale_keys:
            self._hits.pop(k, None)
            self._last_seen.pop(k, None)
        while len(self._hits) >= self._max_keys and self._last_seen:
            oldest_key = min(self._last_seen, key=lambda k: self._last_seen[k])
            self._hits.pop(oldest_key, None)
            self._last_seen.pop(oldest_key, None)

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            self._ops += 1
            if (self._ops & 0xFF) == 0 or (key not in self._hits and len(self._hits) >= self._max_keys):
                self._prune_stale_locked(cutoff)
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            self._last_seen[key] = now
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def key_count(self) -> int:
        with self._lock:
            return len(self._hits)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._last_seen.clear()
            self._ops = 0
