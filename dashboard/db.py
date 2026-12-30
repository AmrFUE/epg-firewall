"""
PostgreSQL storage layer for EPG Firewall Dashboard.
Stores multi-domain routing/DNS verification configs, runtime settings, and hashed users.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Dict, List, Optional

import psycopg2
import psycopg2.extras

logger = logging.getLogger("EPG-DB")

DATABASE_URL = os.environ.get("DATABASE_URL", "")
PBKDF2_ITERATIONS = 260_000

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS domains (
    domain                  TEXT PRIMARY KEY,
    destination_host        TEXT NOT NULL DEFAULT '',
    destination_port        INTEGER NOT NULL DEFAULT 25,
    destination_tls         TEXT NOT NULL DEFAULT 'starttls',
    null_sender_fallback    BOOLEAN NOT NULL DEFAULT FALSE,
    inbound_enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    outbound_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    outbound_allowed_ips    TEXT NOT NULL DEFAULT '',
    outbound_api_key_hash   TEXT NOT NULL DEFAULT '',
    outbound_api_key_prefix TEXT NOT NULL DEFAULT '',
    verification_token      TEXT NOT NULL,
    mx_verified             BOOLEAN NOT NULL DEFAULT FALSE,
    txt_verified            BOOLEAN NOT NULL DEFAULT FALSE,
    spf_detected            TEXT NOT NULL DEFAULT '',
    dmarc_detected          TEXT NOT NULL DEFAULT '',
    last_verified_at        TIMESTAMPTZ,
    spam_action             TEXT NOT NULL DEFAULT 'tag',
    phishing_action         TEXT NOT NULL DEFAULT 'block',
    malware_action          TEXT NOT NULL DEFAULT 'block',
    fail_policy             TEXT NOT NULL DEFAULT 'quarantine',
    silent_drop             BOOLEAN NOT NULL DEFAULT FALSE,
    notes                   TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'analyst',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


def hash_secret(plain: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_secret(plain: str, stored_hash: str) -> bool:
    if not plain or not stored_hash or "$" not in stored_hash:
        return False
    try:
        scheme, iters_s, salt_hex, digest_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            plain.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iters_s),
        ).hex()
        return hmac.compare_digest(derived, digest_hex)
    except Exception:
        return False


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, prefix, pbkdf2_hash)."""
    raw = "epg_" + secrets.token_urlsafe(24)
    return raw, raw[:10] + "...", hash_secret(raw)


def generate_verification_token() -> str:
    return "epg-verify=" + secrets.token_hex(16)


def _serialize_row(row: dict) -> dict:
    out = dict(row)
    for k, v in list(out.items()):
        if hasattr(v, "isoformat"):
            out[k] = v.isoformat()
    return out


class Database:
    def __init__(self, dsn: str = ""):
        self.dsn = dsn or DATABASE_URL

    def _connect(self):
        return psycopg2.connect(self.dsn)

    def init(self, retries: int = 15, delay: float = 2.0):
        for attempt in range(1, retries + 1):
            try:
                with self._connect() as conn:
                    with conn.cursor() as cur:
                        cur.execute(SCHEMA_SQL)
                logger.info("PostgreSQL schema initialized.")
                return
            except Exception as exc:
                if attempt == retries:
                    raise
                logger.warning("Waiting for PostgreSQL (%d/%d): %s", attempt, retries, exc)
                time.sleep(delay)

    # ── Domains
    def list_domains(self, include_secrets: bool = False) -> List[dict]:
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM domains ORDER BY domain ASC")
                rows = [_serialize_row(r) for r in cur.fetchall()]
        if not include_secrets:
            for r in rows:
                r.pop("outbound_api_key_hash", None)
        return rows

    def get_domain(self, domain: str, include_secrets: bool = False) -> Optional[dict]:
        domain = domain.strip().lower().rstrip(".")
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM domains WHERE LOWER(domain) = %s LIMIT 1", (domain,))
                row = cur.fetchone()
        if not row:
            return None
        out = _serialize_row(row)
        if not include_secrets:
            out.pop("outbound_api_key_hash", None)
        return out

    def create_domain(self, data: dict) -> tuple[dict, str]:
        """Create domain record; returns (domain_dict, generated_outbound_key_or_empty)."""
        domain = data["domain"].strip().lower().rstrip(".")
        token = generate_verification_token()
        plain_key = ""
        key_prefix = ""
        key_hash = ""
        if data.get("outbound_enabled"):
            plain_key, key_prefix, key_hash = generate_api_key()

        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """
                    INSERT INTO domains (
                        domain, destination_host, destination_port, destination_tls,
                        null_sender_fallback, inbound_enabled, outbound_enabled,
                        outbound_allowed_ips, outbound_api_key_hash, outbound_api_key_prefix,
                        verification_token, spam_action, phishing_action, malware_action,
                        fail_policy, silent_drop, notes
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING *
                    """,
                    (
                        domain,
                        (data.get("destination_host") or "").strip(),
                        int(data.get("destination_port") or 25),
                        (data.get("destination_tls") or "starttls").lower(),
                        bool(data.get("null_sender_fallback", False)),
                        bool(data.get("inbound_enabled", True)),
                        bool(data.get("outbound_enabled", False)),
                        (data.get("outbound_allowed_ips") or "").strip(),
                        key_hash,
                        key_prefix,
                        token,
                        (data.get("spam_action") or "tag").lower(),
                        (data.get("phishing_action") or "block").lower(),
                        (data.get("malware_action") or "block").lower(),
                        (data.get("fail_policy") or "quarantine").lower(),
                        bool(data.get("silent_drop", False)),
                        (data.get("notes") or "").strip(),
                    ),
                )
                row = _serialize_row(cur.fetchone())
        row.pop("outbound_api_key_hash", None)
        return row, plain_key

    def update_domain(self, domain: str, data: dict) -> Optional[dict]:
        domain = domain.strip().lower().rstrip(".")
        allowed_fields = {
            "destination_host", "destination_port", "destination_tls",
            "null_sender_fallback", "inbound_enabled", "outbound_enabled",
            "outbound_allowed_ips", "spam_action", "phishing_action",
            "malware_action", "fail_policy", "silent_drop", "notes",
        }
        sets = []
        vals = []
        for k, v in data.items():
            if k not in allowed_fields:
                continue
            sets.append(f"{k} = %s")
            vals.append(v)
        if not sets:
            return self.get_domain(domain)
        sets.append("updated_at = NOW()")
        vals.append(domain)
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    f"UPDATE domains SET {', '.join(sets)} WHERE LOWER(domain) = %s RETURNING *",
                    vals,
                )
                row = cur.fetchone()
        if not row:
            return None
        out = _serialize_row(row)
        out.pop("outbound_api_key_hash", None)
        return out

    def rotate_outbound_key(self, domain: str) -> Optional[tuple[str, str]]:
        domain = domain.strip().lower().rstrip(".")
        plain_key, key_prefix, key_hash = generate_api_key()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE domains
                       SET outbound_api_key_hash = %s,
                           outbound_api_key_prefix = %s,
                           updated_at = NOW()
                     WHERE LOWER(domain) = %s
                    """,
                    (key_hash, key_prefix, domain),
                )
                if cur.rowcount == 0:
                    return None
        return plain_key, key_prefix

    def update_dns_status(self, domain: str, status: dict) -> Optional[dict]:
        domain = domain.strip().lower().rstrip(".")
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """
                    UPDATE domains
                       SET mx_verified = %s,
                           txt_verified = %s,
                           spf_detected = %s,
                           dmarc_detected = %s,
                           last_verified_at = NOW(),
                           updated_at = NOW()
                     WHERE LOWER(domain) = %s
                    RETURNING *
                    """,
                    (
                        bool(status.get("mx_verified", False)),
                        bool(status.get("txt_verified", False)),
                        status.get("spf_record", "")[:500],
                        status.get("dmarc_record", "")[:500],
                        domain,
                    ),
                )
                row = cur.fetchone()
        if not row:
            return None
        out = _serialize_row(row)
        out.pop("outbound_api_key_hash", None)
        return out

    def delete_domain(self, domain: str) -> bool:
        domain = domain.strip().lower().rstrip(".")
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM domains WHERE LOWER(domain) = %s", (domain,))
                return cur.rowcount > 0

    # ── Settings
    def get_settings(self) -> Dict[str, str]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT key, value FROM settings")
                return {k: v for k, v in cur.fetchall()}

    def set_settings(self, updates: Dict[str, str]) -> Dict[str, str]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                for k, v in updates.items():
                    cur.execute(
                        """
                        INSERT INTO settings (key, value, updated_at)
                        VALUES (%s, %s, NOW())
                        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
                        """,
                        (str(k), "" if v is None else str(v)),
                    )
        return self.get_settings()

    # ── Users
    def list_users(self) -> List[dict]:
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT username, role, created_at FROM users ORDER BY username ASC")
                return [_serialize_row(r) for r in cur.fetchall()]

    def get_user(self, username: str) -> Optional[dict]:
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT username, password_hash, role FROM users WHERE username = %s", (username,))
                row = cur.fetchone()
        return dict(row) if row else None

    def upsert_user(self, username: str, password: Optional[str], role: str):
        with self._connect() as conn:
            with conn.cursor() as cur:
                if password:
                    pw_hash = hash_secret(password)
                    cur.execute(
                        """
                        INSERT INTO users (username, password_hash, role)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (username)
                        DO UPDATE SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role
                        """,
                        (username, pw_hash, role),
                    )
                else:
                    cur.execute("UPDATE users SET role = %s WHERE username = %s", (role, username))

    def delete_user(self, username: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM users WHERE username = %s", (username,))
                return cur.rowcount > 0
