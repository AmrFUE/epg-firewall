"""
EPG Standalone SMTP Firewall Gateway
=====================================
Multi-domain Secure Email Gateway with NO bundled mail client/server.

- Port 25  (Inbound MX Proxy):
    Accepts mail ONLY for registered, inbound-enabled customer domains.
    Scans through the EPG pipeline, then relays CLEAN/TAGGED mail over SMTP
    (+ STARTTLS / SSL) to each domain's configured destination mail server.

- Port 587 (Outbound Smarthost Relay):
    Accepts mail from customer mail servers authenticated with a per-domain
    SMTP API key (PBKDF2-SHA256) OR matching the domain's outbound IP allowlist.
    Scans outbound mail to protect sender reputation, then resolves the
    recipient domain's public MX record and delivers over SMTP (+ STARTTLS).

- Port 8025 (Internal health endpoint):
    GET /health for Docker/Kubernetes readiness probes.
"""

import asyncio
import collections
import hashlib
import hmac
import json
import logging
import os
import smtplib
import ssl
import time
import uuid
from email import message_from_bytes
from typing import Dict, List, Optional, Tuple

import psycopg2
import psycopg2.extras
import redis
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword

from dns_utils import extract_domain, ip_in_allowlist, resolve_mx_hosts

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [GATEWAY] %(levelname)s %(message)s",
)
logger = logging.getLogger("EPG-Gateway")

# ── Runtime Configuration (no hardcoded customer domains or secrets)
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.environ.get("REDIS_PASSWORD", "") or None
DATABASE_URL = os.environ.get("DATABASE_URL", "")
EMAIL_DIR = os.environ.get("EMAIL_DIR", "/data/emails")
SMTP_HOSTNAME = os.environ.get("SMTP_HOSTNAME", "mail-gateway.local")
INBOUND_PORT = int(os.environ.get("INBOUND_PORT", "25"))
OUTBOUND_PORT = int(os.environ.get("OUTBOUND_PORT", "587"))
HEALTH_PORT = int(os.environ.get("HEALTH_PORT", "8025"))
RESULT_TIMEOUT = int(os.environ.get("RESULT_TIMEOUT", "120"))
MAX_MESSAGE_SIZE_BYTES = int(os.environ.get("MAX_MESSAGE_SIZE_MB", "25")) * 1024 * 1024
MAX_HOPS = int(os.environ.get("MAX_RECEIVED_HOPS", "25"))
RATE_LIMIT_PER_MIN = int(os.environ.get("RATE_LIMIT_PER_MIN", "60"))
TLS_CERT_PATH = os.environ.get("TLS_CERT_PATH", "")
TLS_KEY_PATH = os.environ.get("TLS_KEY_PATH", "")
REQUIRE_TLS_FOR_AUTH = os.environ.get("REQUIRE_TLS_FOR_AUTH", "auto").lower()
DEFAULT_FAIL_POLICY = os.environ.get("DEFAULT_FAIL_POLICY", "quarantine").lower()

DOMAINS_REDIS_KEY = "epg:domains"
SETTINGS_REDIS_KEY = "epg:settings"
QUEUE_REDIS_KEY = "epg:queue"
RESULT_PREFIX = "epg:result:"

os.makedirs(EMAIL_DIR, exist_ok=True)


def get_redis() -> redis.Redis:
    return redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        password=REDIS_PASSWORD,
        decode_responses=True,
        socket_timeout=5,
        socket_connect_timeout=5,
    )


def verify_secret(plain: str, stored_hash: str) -> bool:
    """Verify PBKDF2-SHA256 hash encoded as pbkdf2_sha256$<iters>$<salt_hex>$<hash_hex>."""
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


def build_tls_context() -> Optional[ssl.SSLContext]:
    if not (TLS_CERT_PATH and TLS_KEY_PATH):
        return None
    if not (os.path.exists(TLS_CERT_PATH) and os.path.exists(TLS_KEY_PATH)):
        logger.warning("TLS cert/key configured but files not found; running without STARTTLS.")
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(TLS_CERT_PATH, TLS_KEY_PATH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    logger.info("STARTTLS enabled using %s", TLS_CERT_PATH)
    return ctx


def load_domain_config(domain: str) -> Optional[dict]:
    """Lookup domain routing/policy config from Redis cache (populated by Dashboard/DB)."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return None
    try:
        rdb = get_redis()
        raw = rdb.hget(DOMAINS_REDIS_KEY, domain)
        if raw:
            return json.loads(raw)
    except Exception as exc:
        logger.error("Redis domain lookup failed for %s: %s", domain, exc)

    # Fallback direct read from PostgreSQL if Redis cache is cold/restarted
    if DATABASE_URL:
        try:
            with psycopg2.connect(DATABASE_URL) as conn:
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                    cur.execute("SELECT * FROM domains WHERE LOWER(domain) = %s LIMIT 1", (domain,))
                    row = cur.fetchone()
                    if row:
                        cfg = dict(row)
                        for k, v in list(cfg.items()):
                            if hasattr(v, "isoformat"):
                                cfg[k] = v.isoformat()
                        try:
                            get_redis().hset(DOMAINS_REDIS_KEY, domain, json.dumps(cfg))
                        except Exception:
                            pass
                        return cfg
        except Exception as exc:
            logger.error("PostgreSQL fallback lookup failed for %s: %s", domain, exc)
    return None


def get_effective_hostname() -> str:
    """Use configured gateway hostname from settings if set, else env SMTP_HOSTNAME."""
    try:
        raw = get_redis().get(SETTINGS_REDIS_KEY)
        if raw:
            settings = json.loads(raw)
            if settings.get("GATEWAY_HOSTNAME"):
                return settings["GATEWAY_HOSTNAME"].strip()
    except Exception:
        pass
    return SMTP_HOSTNAME


class RateLimiter:
    """Simple per-IP sliding-window rate limiter (messages per minute)."""

    def __init__(self, limit_per_min: int):
        self.limit = limit_per_min
        self._hits: Dict[str, collections.deque] = collections.defaultdict(collections.deque)

    def allow(self, ip: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        dq = self._hits[ip]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.limit:
            return False
        dq.append(now)
        return True


rate_limiter = RateLimiter(RATE_LIMIT_PER_MIN)


def inject_received_and_defaults(
    raw_bytes: bytes,
    session,
    sender: str,
    recipients: List[str],
    message_id: str,
    hostname: str,
    direction: str,
) -> bytes:
    """Add RFC 5321 Received header and guarantee required headers exist."""
    try:
        peer_ip = session.peer[0] if session.peer else "unknown"
        msg = message_from_bytes(raw_bytes)
        received = (
            f"from {session.host_name or peer_ip} ([{peer_ip}]) by {hostname} "
            f"with ESMTP id {message_id}; {time.strftime('%a, %d %b %Y %H:%M:%S %z')}"
        )
        msg._headers.insert(0, ("Received", received))
        if not msg.get("From") and sender:
            msg["From"] = sender
        if not msg.get("To") and recipients:
            msg["To"] = ", ".join(recipients)
        if not msg.get("Message-ID"):
            msg["Message-ID"] = f"<{message_id}@{hostname}>"
        if not msg.get("Date"):
            msg["Date"] = time.strftime("%a, %d %b %Y %H:%M:%S %z")
        msg["X-EPG-Direction"] = direction
        return msg.as_bytes()
    except Exception as exc:
        logger.error("Failed to inject headers: %s", exc)
        return raw_bytes


def has_mail_loop(raw_bytes: bytes, hostname: str) -> bool:
    """Detect routing loops if MX records accidentally recurse through this gateway."""
    try:
        msg = message_from_bytes(raw_bytes)
        received_headers = msg.get_all("Received", [])
        if len(received_headers) >= MAX_HOPS:
            return True
        our_marker = f"by {hostname.lower()} "
        seen_by_us = sum(1 for h in received_headers if our_marker in str(h).lower())
        return seen_by_us >= 3
    except Exception:
        return False


def tag_message(raw_bytes: bytes, verdict: str, subject_prefix: str, hostname: str) -> bytes:
    try:
        msg = message_from_bytes(raw_bytes)
        for hdr in ("X-Spam-Flag", "X-Spam-Status", "X-EPG-Verdict", "X-EPG-Scanned-By"):
            if hdr in msg:
                del msg[hdr]
        msg["X-Spam-Flag"] = "YES" if verdict == "SPAM" else "NO"
        msg["X-Spam-Status"] = "Yes" if verdict == "SPAM" else "No"
        msg["X-EPG-Verdict"] = verdict
        msg["X-EPG-Scanned-By"] = hostname
        if subject_prefix:
            original_subject = msg.get("Subject", "")
            if not original_subject.startswith(subject_prefix):
                if "Subject" in msg:
                    del msg["Subject"]
                msg["Subject"] = f"{subject_prefix}{original_subject}"
        return msg.as_bytes()
    except Exception as exc:
        logger.error("Failed to tag message: %s", exc)
        return raw_bytes


def mark_scanned(raw_bytes: bytes, verdict: str, hostname: str) -> bytes:
    try:
        msg = message_from_bytes(raw_bytes)
        msg["X-EPG-Scanned-By"] = hostname
        msg["X-EPG-Verdict"] = verdict
        return msg.as_bytes()
    except Exception:
        return raw_bytes


def send_via_smtp(
    host: str,
    port: int,
    tls_mode: str,
    sender: str,
    recipients: List[str],
    content_bytes: bytes,
    hostname: str,
    timeout: int = 30,
) -> Tuple[bool, str]:
    """Send message to a destination host with configured TLS mode."""
    tls_mode = (tls_mode or "starttls").lower()
    ctx = ssl.create_default_context()
    try:
        if tls_mode == "ssl":
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx, local_hostname=hostname) as smtp:
                smtp.ehlo(hostname)
                smtp.sendmail(sender or "", recipients, content_bytes)
        else:
            with smtplib.SMTP(host, port, timeout=timeout, local_hostname=hostname) as smtp:
                smtp.ehlo(hostname)
                if tls_mode == "starttls" and smtp.has_extn("starttls"):
                    smtp.starttls(context=ctx)
                    smtp.ehlo(hostname)
                smtp.sendmail(sender or "", recipients, content_bytes)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def deliver_inbound(
    domain_cfg: dict,
    sender: str,
    recipients: List[str],
    content_bytes: bytes,
    hostname: str,
) -> Tuple[bool, str]:
    """Forward inbound message to the customer's configured destination mail server."""
    host = (domain_cfg.get("destination_host") or "").strip()
    port = int(domain_cfg.get("destination_port") or 25)
    tls_mode = domain_cfg.get("destination_tls") or "starttls"
    if not host:
        return False, "No destination mail server configured for domain"

    envelope_sender = "" if domain_cfg.get("null_sender_fallback") else (sender or "")
    ok, err = send_via_smtp(host, port, tls_mode, envelope_sender, recipients, content_bytes, hostname)
    if ok:
        logger.info("INBOUND delivered %s -> %s:%s (%s)", recipients, host, port, tls_mode)
    else:
        logger.error("INBOUND delivery failed %s -> %s:%s: %s", recipients, host, port, err)
    return ok, err


def deliver_outbound(
    sender: str,
    recipients: List[str],
    content_bytes: bytes,
    hostname: str,
) -> Tuple[bool, str]:
    """Group recipients by domain, resolve public MX records, and deliver via SMTP."""
    by_domain: Dict[str, List[str]] = collections.defaultdict(list)
    for rcpt in recipients:
        by_domain[extract_domain(rcpt)].append(rcpt)

    errors: List[str] = []
    for rcpt_domain, rcpts in by_domain.items():
        mx_hosts = resolve_mx_hosts(rcpt_domain)
        if not mx_hosts:
            errors.append(f"No MX/A record found for {rcpt_domain}")
            continue
        delivered = False
        last_err = ""
        for mx_host in mx_hosts:
            ok, err = send_via_smtp(mx_host, 25, "starttls", sender, rcpts, content_bytes, hostname)
            if ok:
                logger.info("OUTBOUND delivered %s -> MX %s:25", rcpts, mx_host)
                delivered = True
                break
            last_err = err
            logger.warning("OUTBOUND MX %s failed for %s: %s", mx_host, rcpts, err)
        if not delivered:
            errors.append(f"{rcpt_domain}: {last_err}")

    if errors:
        return False, "; ".join(errors)
    return True, ""


async def queue_and_wait(
    direction: str,
    domain: str,
    sender: str,
    recipients: List[str],
    content_bytes: bytes,
    message_id: str,
    domain_cfg: dict,
) -> Optional[dict]:
    """Write .eml to shared queue volume, push job to Redis, and await orchestrator verdict."""
    eml_path = os.path.join(EMAIL_DIR, f"{message_id}.eml")
    with open(eml_path, "wb") as f:
        f.write(content_bytes)

    job = {
        "eml_path": eml_path,
        "direction": direction,
        "domain": domain,
        "domain_policy": {
            "spam_action": domain_cfg.get("spam_action", "tag"),
            "phishing_action": domain_cfg.get("phishing_action", "block"),
            "malware_action": domain_cfg.get("malware_action", "block"),
            "fail_policy": domain_cfg.get("fail_policy", DEFAULT_FAIL_POLICY),
        },
        "envelope": {
            "from": sender,
            "to": recipients,
            "message_id": message_id,
            "direction": direction,
            "domain": domain,
        },
    }

    rdb = get_redis()
    rdb.rpush(QUEUE_REDIS_KEY, json.dumps(job))
    logger.info("[%s] Queued %s mail (%s -> %s)", message_id[:8], direction.upper(), sender, recipients)

    result_key = f"{RESULT_PREFIX}{message_id}"
    for _ in range(RESULT_TIMEOUT):
        raw = rdb.get(result_key)
        if raw:
            return json.loads(raw)
        await asyncio.sleep(1)
    return None


class InboundMXHandler:
    """Port 25 handler — accepts inbound mail ONLY for configured customer domains."""

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        peer_ip = session.peer[0] if session.peer else "unknown"
        if not rate_limiter.allow(peer_ip):
            logger.warning("INBOUND rate limit hit from %s", peer_ip)
            return "421 4.7.0 Too many messages from your IP, try again later"

        rcpt_domain = extract_domain(address)
        cfg = load_domain_config(rcpt_domain)
        if not cfg or not cfg.get("inbound_enabled", True):
            logger.warning("INBOUND rejected unknown/disabled domain %s from %s", address, peer_ip)
            return f"550 5.7.1 Relay access denied for <{address}>"

        if not cfg.get("destination_host"):
            logger.warning("INBOUND domain %s has no destination_host configured", rcpt_domain)
            return "451 4.3.0 Domain mail routing not yet configured"

        envelope.rcpt_tos.append(address)
        return "250 2.1.5 OK"

    async def handle_DATA(self, server, session, envelope) -> str:
        hostname = get_effective_hostname()
        message_id = str(uuid.uuid4())
        sender = envelope.mail_from or ""
        recipients = list(envelope.rcpt_tos)

        if has_mail_loop(envelope.content, hostname):
            logger.error("[%s] Mail loop detected, rejecting", message_id[:8])
            return "554 5.4.6 Routing loop detected"

        content = inject_received_and_defaults(
            envelope.content, session, sender, recipients, message_id, hostname, "inbound"
        )

        # Group by recipient domain so multi-domain messages respect each domain's route & policy
        by_domain: Dict[str, List[str]] = collections.defaultdict(list)
        for rcpt in recipients:
            by_domain[extract_domain(rcpt)].append(rcpt)

        primary_domain = next(iter(by_domain.keys()))
        primary_cfg = load_domain_config(primary_domain) or {}
        result = await queue_and_wait(
            "inbound", primary_domain, sender, recipients, content, message_id, primary_cfg
        )

        if result is None:
            fail_policy = (primary_cfg.get("fail_policy") or DEFAULT_FAIL_POLICY).lower()
            logger.warning("[%s] Pipeline timeout — applying fail_policy=%s", message_id[:8], fail_policy)
            if fail_policy == "tempfail":
                return "451 4.3.0 Security scan timed out, please retry"
            if fail_policy == "quarantine":
                return "250 2.0.0 Message accepted for delayed inspection"
            # Explicit deliver fallback
            content = mark_scanned(content, "SCAN_TIMEOUT", hostname)
        else:
            action = result.get("action", "DELIVERED")
            verdict = result.get("final_verdict", "CLEAN")
            reason = result.get("block_reason", "Security policy violation")

            if action == "BLOCKED":
                logger.info("[%s] INBOUND BLOCKED (%s): %s", message_id[:8], verdict, reason)
                if primary_cfg.get("silent_drop"):
                    return "250 2.0.0 Message accepted"
                return f"550 5.7.1 Message rejected by EPG ({verdict})"

            if action == "QUARANTINED":
                logger.info("[%s] INBOUND QUARANTINED (%s): %s", message_id[:8], verdict, reason)
                return "250 2.0.0 Message queued for administrator review"

            if action == "TAGGED":
                prefix = "[SPAM] " if verdict == "SPAM" else f"[{verdict}] "
                content = tag_message(content, verdict, prefix, hostname)
            else:
                content = mark_scanned(content, verdict, hostname)

        errors = []
        for dom, rcpts in by_domain.items():
            cfg = load_domain_config(dom)
            if not cfg:
                errors.append(f"No routing for {dom}")
                continue
            ok, err = deliver_inbound(cfg, sender, rcpts, content, hostname)
            if not ok:
                errors.append(f"{dom}: {err}")

        if errors:
            return f"451 4.4.1 Temporary failure forwarding mail: {'; '.join(errors)}"
        return "250 2.0.0 Message delivered"


class OutboundSmarthostHandler:
    """Port 587 handler — authenticated / IP-allowlisted outbound relay for customer domains."""

    async def handle_MAIL(self, server, session, envelope, address, mail_options):
        peer_ip = session.peer[0] if session.peer else "unknown"
        if not rate_limiter.allow(peer_ip):
            return "421 4.7.0 Rate limit exceeded"

        sender_domain = extract_domain(address)
        cfg = load_domain_config(sender_domain)
        if not cfg or not cfg.get("outbound_enabled", False):
            logger.warning("OUTBOUND rejected unauthorized domain %s from %s", address, peer_ip)
            return "550 5.7.1 Outbound relay not enabled for sender domain"

        auth_data = getattr(session, "auth_data", None)
        authed_domain = auth_data.get("domain") if isinstance(auth_data, dict) else None
        if authed_domain == sender_domain:
            envelope.mail_from = address
            return "250 2.1.0 OK"

        if ip_in_allowlist(peer_ip, cfg.get("outbound_allowed_ips", "")):
            envelope.mail_from = address
            return "250 2.1.0 OK"

        logger.warning("OUTBOUND rejected unauthenticated relay for %s from %s", address, peer_ip)
        return "530 5.7.0 Authentication required or IP not allowlisted"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if "@" not in address:
            return "501 5.1.3 Invalid recipient address"
        envelope.rcpt_tos.append(address)
        return "250 2.1.5 OK"

    async def handle_DATA(self, server, session, envelope) -> str:
        hostname = get_effective_hostname()
        message_id = str(uuid.uuid4())
        sender = envelope.mail_from or ""
        recipients = list(envelope.rcpt_tos)
        sender_domain = extract_domain(sender)
        cfg = load_domain_config(sender_domain) or {}

        content = inject_received_and_defaults(
            envelope.content, session, sender, recipients, message_id, hostname, "outbound"
        )

        result = await queue_and_wait(
            "outbound", sender_domain, sender, recipients, content, message_id, cfg
        )

        if result is None:
            fail_policy = (cfg.get("fail_policy") or DEFAULT_FAIL_POLICY).lower()
            logger.warning("[%s] OUTBOUND scan timeout — fail_policy=%s", message_id[:8], fail_policy)
            if fail_policy == "tempfail":
                return "451 4.3.0 Security scan timed out, please retry"
            if fail_policy == "quarantine":
                return "250 2.0.0 Outbound message held for review"
            content = mark_scanned(content, "SCAN_TIMEOUT", hostname)
        else:
            action = result.get("action", "DELIVERED")
            verdict = result.get("final_verdict", "CLEAN")
            reason = result.get("block_reason", "Security policy violation")

            if action == "BLOCKED":
                logger.info("[%s] OUTBOUND BLOCKED (%s): %s", message_id[:8], verdict, reason)
                return f"550 5.7.1 Outbound message blocked ({verdict}): {reason}"
            if action == "QUARANTINED":
                logger.info("[%s] OUTBOUND QUARANTINED (%s): %s", message_id[:8], verdict, reason)
                return "250 2.0.0 Outbound message queued for administrator review"
            content = mark_scanned(content, verdict, hostname)

        ok, err = deliver_outbound(sender, recipients, content, hostname)
        if not ok:
            return f"451 4.4.1 Temporary failure delivering outbound mail: {err}"
        return "250 2.0.0 Outbound message relayed"


def outbound_authenticator(server, session, envelope, mechanism, auth_data):
    """Authenticate outbound SMTP submission using per-domain username (domain) + API key."""
    if mechanism not in ("LOGIN", "PLAIN") or not isinstance(auth_data, LoginPassword):
        return AuthResult(success=False, handled=False)

    username = auth_data.login.decode("utf-8", errors="ignore").strip().lower()
    password = auth_data.password.decode("utf-8", errors="ignore")

    # Username can be the domain itself (e.g. company.com) or stored outbound_smtp_user
    domain = username.split("@")[-1] if "@" in username else username
    cfg = load_domain_config(domain)
    if not cfg or not cfg.get("outbound_enabled", False):
        return AuthResult(success=False, handled=False)

    stored_hash = cfg.get("outbound_api_key_hash", "")
    if verify_secret(password, stored_hash):
        logger.info("OUTBOUND SMTP AUTH succeeded for domain %s", domain)
        return AuthResult(success=True, auth_data={"domain": domain})

    logger.warning("OUTBOUND SMTP AUTH failed for domain %s", domain)
    return AuthResult(success=False, handled=False)


async def handle_health(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    await reader.read(1024)
    redis_ok = False
    try:
        redis_ok = bool(get_redis().ping())
    except Exception:
        pass
    body = json.dumps({
        "status": "healthy" if redis_ok else "degraded",
        "service": "epg-smtp-gateway",
        "redis": redis_ok,
        "inbound_port": INBOUND_PORT,
        "outbound_port": OUTBOUND_PORT,
    }).encode("utf-8")
    code = b"200 OK" if redis_ok else b"503 Service Unavailable"
    resp = (
        b"HTTP/1.1 " + code + b"\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n" + body
    )
    writer.write(resp)
    await writer.drain()
    writer.close()


async def main():
    tls_ctx = build_tls_context()
    require_tls_auth = (
        bool(tls_ctx) if REQUIRE_TLS_FOR_AUTH == "auto" else REQUIRE_TLS_FOR_AUTH == "true"
    )

    inbound_ctrl = Controller(
        InboundMXHandler(),
        hostname="0.0.0.0",
        port=INBOUND_PORT,
        server_hostname=SMTP_HOSTNAME,
        data_size_limit=MAX_MESSAGE_SIZE_BYTES,
        tls_context=tls_ctx,
    )
    outbound_ctrl = Controller(
        OutboundSmarthostHandler(),
        hostname="0.0.0.0",
        port=OUTBOUND_PORT,
        server_hostname=SMTP_HOSTNAME,
        data_size_limit=MAX_MESSAGE_SIZE_BYTES,
        tls_context=tls_ctx,
        authenticator=outbound_authenticator,
        auth_required=False,  # Allows IP-allowlisted relays without AUTH; enforced in handle_MAIL
        auth_require_tls=require_tls_auth,
    )

    inbound_ctrl.start()
    outbound_ctrl.start()
    health_server = await asyncio.start_server(handle_health, "0.0.0.0", HEALTH_PORT)

    logger.info(
        "EPG SMTP Gateway started | Inbound MX :%d | Outbound Smarthost :%d | Health :%d | TLS=%s",
        INBOUND_PORT,
        OUTBOUND_PORT,
        HEALTH_PORT,
        bool(tls_ctx),
    )
    try:
        async with health_server:
            await health_server.serve_forever()
    finally:
        inbound_ctrl.stop()
        outbound_ctrl.stop()


if __name__ == "__main__":
    asyncio.run(main())
