"""
EPG Standalone Firewall — Admin Dashboard API
==============================================
Pure email firewall management UI & API (no bundled mail server / IMAP client).

Key features:
  - Multi-domain routing (Inbound MX Proxy + Outbound Smarthost Relay)
  - DNS record generator (MX, TXT verification, SPF, DMARC) + live DNS verifier
  - Non-destructive destination SMTP connectivity test
  - Per-domain outbound SMTP API keys (PBKDF2-SHA256) & CIDR allowlists
  - Live runtime settings (PostgreSQL + Redis sync, optional external services)
  - SMTP-based quarantine release (inbound -> destination server, outbound -> MX)
  - PBKDF2-SHA256 hashed dashboard user accounts
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import ssl
import time
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime
from email import message_from_bytes, policy
from typing import AsyncGenerator, List, Optional

import httpx
import redis.asyncio as aioredis
from fastapi import Cookie, Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from db import Database, hash_secret, verify_secret
from dns_verifier import (
    build_required_dns_records,
    resolve_mx_hosts,
    test_smtp_destination,
    verify_domain_dns,
)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [DASHBOARD] %(levelname)s %(message)s",
)
logger = logging.getLogger("EPG-Dashboard")

# ── Config
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.environ.get("REDIS_PASSWORD", "") or None
DATABASE_URL = os.environ.get("DATABASE_URL", "")
DASHBOARD_USER = os.environ.get("DASHBOARD_USER", "admin")
DASHBOARD_PASS = os.environ.get("DASHBOARD_PASS", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "") or secrets.token_hex(32)
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
PORT = int(os.environ.get("PORT", "8080"))
QUARANTINE_DIR = os.environ.get("QUARANTINE_DIR", "/data/quarantine")
EPG_ENV_PATH = os.environ.get("EPG_ENV_PATH", "/data/epg-config/.env")
SMTP_HOSTNAME = os.environ.get("SMTP_HOSTNAME", "")

DOMAINS_REDIS_KEY = "epg:domains"
SETTINGS_REDIS_KEY = "epg:settings"

API_KEY_FIELDS = [
    "OTX_API_KEY",
    "MALWAREBAZAAR_API_KEY",
    "URLHAUS_API_KEY",
    "VT_API_KEY",
    "ANYRUN_API_KEY",
]

DEFAULT_SETTINGS = {
    "GATEWAY_HOSTNAME": SMTP_HOSTNAME,
    "GATEWAY_PUBLIC_IP": "",
    "ENABLE_MALWARE": "true",
    "ENABLE_SPAM": "true",
    "ENABLE_PHISHING": "false",
    "PHISHGUARD_URL": "",
    "PHISHGUARD_API_KEY": "",
    "ENABLE_DYNAMIC": "false",
    "DYNAMIC_URL": "",
    "DYNAMIC_API_KEY": "",
    "OTX_API_KEY": "",
    "MALWAREBAZAAR_API_KEY": "",
    "URLHAUS_API_KEY": "",
    "VT_API_KEY": "",
    "ANYRUN_API_KEY": "",
}

if not os.environ.get("SECRET_KEY"):
    logger.warning("SECRET_KEY is not set; generated an ephemeral key (sessions reset on restart).")
if not DASHBOARD_PASS:
    DASHBOARD_PASS = "change-me-immediately"
    logger.warning("DASHBOARD_PASS is not set; using temporary bootstrap password. Set DASHBOARD_PASS in .env!")

db = Database(DATABASE_URL)
signer = URLSafeTimedSerializer(SECRET_KEY)
_redis: Optional[aioredis.Redis] = None
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


async def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        _redis = aioredis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            password=REDIS_PASSWORD,
            decode_responses=True,
        )
    return _redis


async def sync_domains_to_redis():
    """Mirror PostgreSQL domains table (including key hashes) into Redis for the SMTP gateway."""
    rdb = await get_redis()
    rows = db.list_domains(include_secrets=True)
    pipe = rdb.pipeline()
    pipe.delete(DOMAINS_REDIS_KEY)
    for row in rows:
        pipe.hset(DOMAINS_REDIS_KEY, row["domain"].lower(), json.dumps(row))
    await pipe.execute()
    logger.info("Synced %d domain(s) to Redis.", len(rows))


async def sync_settings_to_redis():
    rdb = await get_redis()
    merged = dict(DEFAULT_SETTINGS)
    merged.update(read_env_file())
    merged.update(db.get_settings())
    await rdb.set(SETTINGS_REDIS_KEY, json.dumps(merged))
    return merged


def read_env_file() -> dict:
    env_vars = {}
    if os.path.exists(EPG_ENV_PATH):
        with open(EPG_ENV_PATH, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    env_vars[k.strip()] = v.strip()
    return env_vars


def write_env_file(env_vars: dict):
    os.makedirs(os.path.dirname(EPG_ENV_PATH), exist_ok=True)
    lines = []
    if os.path.exists(EPG_ENV_PATH):
        with open(EPG_ENV_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()

    written = set()
    for i, line in enumerate(lines):
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k in env_vars:
                lines[i] = f"{k}={env_vars[k]}\n"
                written.add(k)

    for k, v in env_vars.items():
        if k not in written:
            lines.append(f"{k}={v}\n")

    with open(EPG_ENV_PATH, "w", encoding="utf-8") as f:
        f.writelines(lines)


def _extract_email_domain(addr: str) -> str:
    if not addr:
        return ""
    m = re.search(r"<([^>]+)>", addr)
    clean = m.group(1) if m else addr
    if "@" not in clean:
        return ""
    return clean.rsplit("@", 1)[1].strip().lower().rstrip(">.")


def _find_eml_path(email_id: str) -> Optional[str]:
    if not re.match(r"^[A-Za-z0-9_.-]+$", email_id or ""):
        return None
    if os.path.exists(QUARANTINE_DIR):
        for root, _, files in os.walk(QUARANTINE_DIR):
            if f"{email_id}.eml" in files:
                return os.path.join(root, f"{email_id}.eml")
    return None


def _smtp_send(host: str, port: int, tls_mode: str, sender: str, recipients: List[str], content: bytes, hostname: str):
    ctx = ssl.create_default_context()
    tls_mode = (tls_mode or "starttls").lower()
    if tls_mode == "ssl":
        with smtplib.SMTP_SSL(host, int(port), timeout=20, context=ctx, local_hostname=hostname) as smtp:
            smtp.ehlo(hostname)
            smtp.sendmail(sender or "", recipients, content)
    else:
        with smtplib.SMTP(host, int(port), timeout=20, local_hostname=hostname) as smtp:
            smtp.ehlo(hostname)
            if tls_mode == "starttls" and smtp.has_extn("starttls"):
                smtp.starttls(context=ctx)
                smtp.ehlo(hostname)
            smtp.sendmail(sender or "", recipients, content)


def _release_via_smtp(eml_path: str, email_id: str) -> tuple[bool, str]:
    """Re-deliver a quarantined email via SMTP (no IMAP required)."""
    with open(eml_path, "rb") as f:
        content = f.read()

    msg = message_from_bytes(content)
    direction = (msg.get("X-EPG-Direction") or "inbound").strip().lower()
    original_subject = msg.get("Subject", "")
    if not original_subject.startswith("[RELEASED] "):
        if "Subject" in msg:
            del msg["Subject"]
        msg["Subject"] = f"[RELEASED] {original_subject}"
    if "X-EPG-Released" not in msg:
        msg.add_header("X-EPG-Released", "true")
    content = msg.as_bytes()

    recipients = []
    for hdr in ("To", "Cc"):
        for val in msg.get_all(hdr, []):
            m = re.search(r"<([^>]+)>", val)
            addr = (m.group(1) if m else val).strip()
            if "@" in addr:
                recipients.append(addr)

    if not recipients:
        return False, "No valid recipient addresses found in quarantined message"

    sender = msg.get("From", "")
    sm = re.search(r"<([^>]+)>", sender)
    sender_addr = (sm.group(1) if sm else sender).strip()
    settings = db.get_settings()
    hostname = settings.get("GATEWAY_HOSTNAME") or SMTP_HOSTNAME or "epg-gateway.local"

    errors = []
    for rcpt in recipients:
        rcpt_domain = _extract_email_domain(rcpt)
        if direction == "outbound":
            mx_hosts = resolve_mx_hosts(rcpt_domain)
            if not mx_hosts:
                errors.append(f"No MX record for {rcpt_domain}")
                continue
            ok = False
            last_err = ""
            for mx in mx_hosts:
                try:
                    _smtp_send(mx, 25, "starttls", sender_addr, [rcpt], content, hostname)
                    ok = True
                    break
                except Exception as exc:
                    last_err = str(exc)
            if not ok:
                errors.append(f"{rcpt}: {last_err}")
        else:
            dcfg = db.get_domain(rcpt_domain)
            if not dcfg or not dcfg.get("destination_host"):
                errors.append(f"Domain {rcpt_domain} has no destination mail server configured")
                continue
            env_from = "" if dcfg.get("null_sender_fallback") else sender_addr
            try:
                _smtp_send(
                    dcfg["destination_host"],
                    int(dcfg.get("destination_port") or 25),
                    dcfg.get("destination_tls") or "starttls",
                    env_from,
                    [rcpt],
                    content,
                    hostname,
                )
            except Exception as exc:
                errors.append(f"{rcpt}: {exc}")

    if errors:
        return False, "; ".join(errors)
    return True, f"Released via SMTP to: {', '.join(recipients)}"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if DATABASE_URL:
        db.init()
        await sync_settings_to_redis()
        await sync_domains_to_redis()
    else:
        logger.warning("DATABASE_URL is not configured; multi-domain persistence disabled.")
    yield
    if _redis is not None:
        await _redis.aclose()


app = FastAPI(title="EPG Firewall Dashboard", docs_url=None, redoc_url=None, lifespan=lifespan)


# ── Auth helpers
def make_token(username: str, role: str) -> str:
    return signer.dumps({"user": username, "role": role, "ts": time.time()})


def check_token(token: str) -> Optional[dict]:
    try:
        return signer.loads(token, max_age=86400)
    except (BadSignature, SignatureExpired):
        return None


def require_auth(session: Optional[str] = Cookie(default=None)):
    data = check_token(session) if session else None
    if not data:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return data


def require_admin(user_data: dict = Depends(require_auth)):
    if user_data.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required")
    return user_data


# ── Health
@app.get("/health")
async def health():
    redis_ok = False
    try:
        rdb = await get_redis()
        redis_ok = bool(await rdb.ping())
    except Exception:
        pass
    return {"status": "healthy" if redis_ok else "degraded", "service": "epg-dashboard", "redis": redis_ok}


# ── Auth routes
@app.post("/login")
async def login(request: Request):
    form = await request.form()
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""

    if hmac.compare_digest(username, DASHBOARD_USER) and hmac.compare_digest(password, DASHBOARD_PASS):
        resp = JSONResponse({"status": "ok", "role": "admin", "username": username})
        resp.set_cookie(
            "session", make_token(username, "admin"),
            httponly=True, samesite="lax", secure=COOKIE_SECURE, max_age=86400,
        )
        return resp

    if DATABASE_URL:
        user = db.get_user(username)
        if user and verify_secret(password, user["password_hash"]):
            resp = JSONResponse({"status": "ok", "role": user["role"], "username": username})
            resp.set_cookie(
                "session", make_token(username, user["role"]),
                httponly=True, samesite="lax", secure=COOKIE_SECURE, max_age=86400,
            )
            return resp

    logger.warning("Login failed for user: %s", username)
    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.get("/logout")
async def logout():
    resp = RedirectResponse(url="/", status_code=302)
    resp.delete_cookie("session")
    return resp


# ── Domains & DNS Management
@app.get("/api/domains")
async def list_domains(_=Depends(require_auth)):
    settings = await _get_settings_dict()
    return {
        "gateway_hostname": settings.get("GATEWAY_HOSTNAME", ""),
        "gateway_public_ip": settings.get("GATEWAY_PUBLIC_IP", ""),
        "domains": db.list_domains(),
    }


@app.post("/api/domains")
async def add_domain(request: Request, _=Depends(require_admin)):
    data = await request.json()
    domain = (data.get("domain") or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise HTTPException(status_code=400, detail="Invalid domain name (e.g. company.com)")
    if db.get_domain(domain):
        raise HTTPException(status_code=409, detail=f"Domain '{domain}' already exists")

    port = int(data.get("destination_port") or 25)
    if not (1 <= port <= 65535):
        raise HTTPException(status_code=400, detail="destination_port must be 1-65535")

    created, outbound_api_key = db.create_domain(data)
    await sync_domains_to_redis()
    settings = await _get_settings_dict()
    dns_info = build_required_dns_records(
        created,
        settings.get("GATEWAY_HOSTNAME", ""),
        settings.get("GATEWAY_PUBLIC_IP", ""),
    )
    return {
        "status": "ok",
        "domain": created,
        "dns": dns_info,
        "outbound_api_key": outbound_api_key or None,
    }


@app.put("/api/domains/{domain}")
async def edit_domain(domain: str, request: Request, _=Depends(require_admin)):
    data = await request.json()
    updated = db.update_domain(domain, data)
    if not updated:
        raise HTTPException(status_code=404, detail="Domain not found")
    generated_key = None
    if data.get("outbound_enabled") and not updated.get("outbound_api_key_prefix"):
        res = db.rotate_outbound_key(domain)
        if res:
            generated_key, prefix = res
            updated["outbound_api_key_prefix"] = prefix
    await sync_domains_to_redis()
    return {"status": "ok", "domain": updated, "outbound_api_key": generated_key}


@app.delete("/api/domains/{domain}")
async def remove_domain(domain: str, _=Depends(require_admin)):
    if not db.delete_domain(domain):
        raise HTTPException(status_code=404, detail="Domain not found")
    await sync_domains_to_redis()
    return {"status": "ok"}


@app.get("/api/domains/{domain}/dns")
async def get_domain_dns(domain: str, _=Depends(require_auth)):
    dcfg = db.get_domain(domain)
    if not dcfg:
        raise HTTPException(status_code=404, detail="Domain not found")
    settings = await _get_settings_dict()
    return build_required_dns_records(
        dcfg,
        settings.get("GATEWAY_HOSTNAME", ""),
        settings.get("GATEWAY_PUBLIC_IP", ""),
    )


@app.post("/api/domains/{domain}/verify-dns")
async def verify_domain_dns_endpoint(domain: str, _=Depends(require_admin)):
    dcfg = db.get_domain(domain)
    if not dcfg:
        raise HTTPException(status_code=404, detail="Domain not found")
    settings = await _get_settings_dict()
    expected_mx = settings.get("GATEWAY_HOSTNAME", "")
    result = await asyncio.to_thread(
        verify_domain_dns, dcfg["domain"], dcfg["verification_token"], expected_mx
    )
    updated = db.update_dns_status(domain, result)
    await sync_domains_to_redis()
    return {"status": "ok", "verification": result, "domain": updated}


@app.post("/api/domains/{domain}/test-smtp")
async def test_domain_smtp_endpoint(domain: str, _=Depends(require_admin)):
    dcfg = db.get_domain(domain)
    if not dcfg:
        raise HTTPException(status_code=404, detail="Domain not found")
    result = await asyncio.to_thread(
        test_smtp_destination,
        dcfg.get("destination_host", ""),
        int(dcfg.get("destination_port") or 25),
        dcfg.get("destination_tls") or "starttls",
    )
    return result


@app.post("/api/domains/{domain}/rotate-outbound-key")
async def rotate_domain_outbound_key(domain: str, _=Depends(require_admin)):
    res = db.rotate_outbound_key(domain)
    if not res:
        raise HTTPException(status_code=404, detail="Domain not found")
    plain_key, prefix = res
    await sync_domains_to_redis()
    return {
        "status": "ok",
        "domain": domain,
        "username": domain.lower(),
        "outbound_api_key": plain_key,
        "outbound_api_key_prefix": prefix,
    }


# ── Settings & Users
async def _get_settings_dict() -> dict:
    merged = dict(DEFAULT_SETTINGS)
    merged.update(read_env_file())
    if DATABASE_URL:
        merged.update(db.get_settings())
    return merged


@app.get("/api/settings")
async def get_settings(_=Depends(require_auth)):
    return await _get_settings_dict()


@app.post("/api/settings")
async def save_settings(request: Request, _=Depends(require_admin)):
    data = await request.json()
    clean = {str(k): ("" if v is None else str(v).strip()) for k, v in data.items()}
    if DATABASE_URL:
        db.set_settings(clean)
    merged = await sync_settings_to_redis()

    api_updates = {k: v for k, v in clean.items() if k in API_KEY_FIELDS}
    if api_updates:
        try:
            write_env_file(api_updates)
        except Exception as exc:
            logger.error("Failed writing .env file: %s", exc)
        for svc_url in ("http://malware-scanner:8003/reload", "http://spam-filter:8001/reload"):
            try:
                req = urllib.request.Request(svc_url, method="POST")
                with urllib.request.urlopen(req, timeout=3):
                    pass
            except Exception as exc:
                logger.warning("Reload call to %s failed: %s", svc_url, exc)

    return {"status": "ok", "settings": merged}


@app.get("/api/users")
async def get_users(_=Depends(require_admin)):
    out = [{"username": DASHBOARD_USER, "role": "admin", "root": True}]
    if DATABASE_URL:
        out.extend(db.list_users())
    return out


@app.post("/api/users")
async def add_user(request: Request, _=Depends(require_admin)):
    data = await request.json()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = data.get("role", "analyst")
    if not username or not password:
        raise HTTPException(status_code=400, detail="Missing username or password")
    if username == DASHBOARD_USER:
        raise HTTPException(status_code=400, detail="Cannot overwrite root admin")
    if role not in ("admin", "analyst"):
        raise HTTPException(status_code=400, detail="Role must be 'admin' or 'analyst'")
    db.upsert_user(username, password, role)
    return {"status": "ok"}


@app.put("/api/users/{username}")
async def update_user(username: str, request: Request, _=Depends(require_admin)):
    if username == DASHBOARD_USER:
        raise HTTPException(status_code=400, detail="Cannot modify root admin")
    data = await request.json()
    user = db.get_user(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    role = data.get("role", user["role"])
    if role not in ("admin", "analyst"):
        raise HTTPException(status_code=400, detail="Role must be 'admin' or 'analyst'")
    db.upsert_user(username, data.get("password") or None, role)
    return {"status": "ok"}


@app.delete("/api/users/{username}")
async def delete_user(username: str, _=Depends(require_admin)):
    if username == DASHBOARD_USER:
        raise HTTPException(status_code=400, detail="Cannot delete root admin")
    db.delete_user(username)
    return {"status": "ok"}


# ── Logs, Stats & SSE
@app.get("/api/stats")
async def get_stats(_=Depends(require_auth)):
    rdb = await get_redis()
    logs = await rdb.lrange("scan_log_list", 0, -1)
    total = len(logs)
    blocked = suspicious = clean = spam = phishing = malware = spam_tagged = 0
    for raw in logs:
        try:
            e = json.loads(raw)
            action = e.get("action", "DELIVERED")
            verdict = e.get("final_verdict", "CLEAN")
            if action == "BLOCKED":
                blocked += 1
                if verdict == "SPAM":
                    spam += 1
                elif verdict == "PHISHING":
                    phishing += 1
                elif verdict == "MALICIOUS":
                    malware += 1
            elif action == "TAGGED":
                spam_tagged += 1
            elif action == "QUARANTINED":
                suspicious += 1
            else:
                if e.get("stages", {}).get("malware", {}).get("overall_verdict") == "SUSPICIOUS":
                    suspicious += 1
                else:
                    clean += 1
        except Exception:
            pass
    return {
        "total": total, "blocked": blocked,
        "suspicious": suspicious, "clean": clean, "spam_tagged": spam_tagged,
        "threats": {"spam": spam, "phishing": phishing, "malware": malware},
    }


@app.get("/api/logs")
async def get_logs(
    page: int = 1,
    limit: int = 50,
    filter: str = "all",
    search: Optional[str] = None,
    verdict: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    direction: Optional[str] = None,
    _=Depends(require_auth),
):
    rdb = await get_redis()
    all_raw = await rdb.lrange("scan_log_list", 0, -1)
    dt_from = dt_to = None
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from.replace("Z", ""))
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to.replace("Z", ""))
        except ValueError:
            pass

    logs = []
    for raw in all_raw:
        try:
            e = json.loads(raw)
            action = e.get("action", "DELIVERED")
            stages = e.get("stages", {})
            is_sus = action == "QUARANTINED" or stages.get("malware", {}).get("overall_verdict") == "SUSPICIOUS"
            if filter == "blocked" and action != "BLOCKED":
                continue
            if filter == "suspicious" and not is_sus:
                continue
            if filter == "spam" and action != "TAGGED":
                continue
            if filter == "clean" and action != "DELIVERED":
                continue
            if verdict and e.get("final_verdict", "").upper() != verdict.upper():
                continue
            if direction and e.get("direction", "inbound").lower() != direction.lower():
                continue
            if dt_from or dt_to:
                try:
                    entry_dt = datetime.fromisoformat(e.get("timestamp", "").replace("Z", ""))
                    if dt_from and entry_dt < dt_from:
                        continue
                    if dt_to and entry_dt > dt_to:
                        continue
                except Exception:
                    continue
            if search:
                s = search.lower()
                from_e = str(e.get("from_email", "")).lower()
                to_e = str(e.get("to_email", "")).lower()
                subj = str(
                    stages.get("malware", {}).get("email", {}).get("subject")
                    or stages.get("spam", {}).get("details", {}).get("subject")
                    or ""
                ).lower()
                if s not in from_e and s not in to_e and s not in subj:
                    continue
            logs.append(e)
        except Exception:
            pass
    start = (page - 1) * limit
    return {"total": len(logs), "page": page, "limit": limit, "logs": logs[start: start + limit]}


@app.get("/api/logs/{email_id}")
async def get_log_detail(email_id: str, _=Depends(require_auth)):
    rdb = await get_redis()
    raw = await rdb.get(f"scan_log:{email_id}")
    if not raw:
        raise HTTPException(status_code=404, detail="Not found")
    return json.loads(raw)


@app.get("/api/stream")
async def sse_stream(_=Depends(require_auth)):
    async def gen() -> AsyncGenerator[str, None]:
        rdb = await get_redis()
        last = await rdb.llen("scan_log_list")
        yield 'data: {"type":"connected"}\n\n'
        while True:
            await asyncio.sleep(2)
            try:
                cur = await rdb.llen("scan_log_list")
                if cur > last:
                    new = await rdb.lrange("scan_log_list", 0, cur - last - 1)
                    for entry in new:
                        yield f"data: {entry}\n\n"
                    last = cur
                else:
                    yield 'data: {"type":"ping"}\n\n'
            except Exception as exc:
                logger.error("SSE error: %s", exc)
                break
    return StreamingResponse(
        gen(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Quarantine (SMTP Release — NO IMAP)
def _extract_subject(entry: dict) -> str:
    stages = entry.get("stages", {})
    return (
        stages.get("malware", {}).get("email", {}).get("subject")
        or stages.get("spam", {}).get("details", {}).get("subject")
        or "(no subject)"
    )


def _extract_score(entry: dict) -> Optional[float]:
    stages = entry.get("stages", {})
    s = stages.get("spam", {}).get("details", {}).get("score")
    if s is not None:
        return s
    return stages.get("malware", {}).get("score")


@app.get("/api/download/{email_id}")
async def download_email(email_id: str, _=Depends(require_auth)):
    path = _find_eml_path(email_id)
    if not path:
        raise HTTPException(status_code=404, detail="Email file not found in quarantine")
    return FileResponse(path, media_type="message/rfc822", filename=f"{email_id}.eml")


@app.post("/api/action/release/{email_id}")
async def release_email(email_id: str, _=Depends(require_auth)):
    path = _find_eml_path(email_id)
    if not path:
        raise HTTPException(status_code=404, detail="Email file not found in quarantine")
    ok, msg = await asyncio.to_thread(_release_via_smtp, path, email_id)
    if ok:
        return {"status": "ok", "message": msg}
    return {"status": "error", "message": f"SMTP release failed: {msg}"}


@app.post("/api/action/block/{email_id}")
async def block_email(email_id: str, _=Depends(require_auth)):
    return {"status": "ok", "message": "Email permanently blocked and retained in quarantine for forensics."}


@app.get("/api/quarantine")
async def list_quarantine(page: int = 1, limit: int = 20, category: str = "all", _=Depends(require_auth)):
    rdb = await get_redis()
    all_raw = await rdb.lrange("scan_log_list", 0, -1)
    q_actions = {"QUARANTINED", "TAGGED", "BLOCKED"}
    cat_map = {"spam": "SPAM", "phishing": "PHISHING", "malware": "MALICIOUS", "suspicious": "SUSPICIOUS"}
    items = []
    for raw in all_raw:
        try:
            e = json.loads(raw)
            action = e.get("action", "DELIVERED")
            if action not in q_actions:
                continue
            verdict = e.get("final_verdict", "CLEAN").upper()
            if category != "all" and cat_map.get(category) and verdict != cat_map[category]:
                continue
            items.append({
                "email_id": e.get("email_id", ""),
                "timestamp": e.get("timestamp", ""),
                "direction": e.get("direction", "inbound"),
                "domain": e.get("domain", ""),
                "from_email": e.get("from_email", ""),
                "to_email": e.get("to_email", []),
                "subject": _extract_subject(e),
                "final_verdict": e.get("final_verdict", "CLEAN"),
                "action": action,
                "scan_time": e.get("scan_time", 0),
                "score": _extract_score(e),
            })
        except Exception:
            pass
    start = (page - 1) * limit
    return {"total": len(items), "page": page, "limit": limit, "items": items[start: start + limit]}


@app.get("/api/quarantine/preview/{email_id}")
async def preview_quarantine_email(email_id: str, _=Depends(require_auth)):
    path = _find_eml_path(email_id)
    if not path:
        raise HTTPException(status_code=404, detail="Email file not found in quarantine")
    with open(path, "rb") as f:
        msg = message_from_bytes(f.read(), policy=policy.default)
    headers = {k: str(msg[k]) for k in msg.keys()}
    body_text = body_html = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain" and not body_text:
                body_text = str(part.get_content())
            elif ct == "text/html" and not body_html:
                body_html = str(part.get_content())
    else:
        if msg.get_content_type() == "text/html":
            body_html = str(msg.get_content())
        else:
            body_text = str(msg.get_content())
    return {
        "email_id": email_id,
        "subject": msg.get("Subject", ""),
        "from": msg.get("From", ""),
        "to": msg.get("To", ""),
        "date": msg.get("Date", ""),
        "body_text": body_text,
        "body_html": body_html,
        "headers": headers,
    }


@app.delete("/api/quarantine/{email_id}")
async def delete_quarantine_email(email_id: str, _=Depends(require_auth)):
    path = _find_eml_path(email_id)
    if path:
        os.remove(path)
    rdb = await get_redis()
    for raw in await rdb.lrange("scan_log_list", 0, -1):
        try:
            if json.loads(raw).get("email_id") == email_id:
                await rdb.lrem("scan_log_list", 1, raw)
                break
        except Exception:
            pass
    await rdb.delete(f"scan_log:{email_id}")
    return {"status": "ok", "message": f"Quarantined email {email_id} deleted"}


@app.post("/api/quarantine/bulk")
async def bulk_quarantine_action(request: Request, _=Depends(require_auth)):
    data = await request.json()
    action = data.get("action")
    email_ids = data.get("email_ids", [])
    if action not in ("release", "delete") or not isinstance(email_ids, list):
        raise HTTPException(status_code=400, detail="Invalid action or email_ids")
    processed = 0
    errors = []
    for eid in email_ids:
        try:
            if action == "delete":
                await delete_quarantine_email(eid)
                processed += 1
            else:
                path = _find_eml_path(eid)
                if not path:
                    errors.append({"email_id": eid, "error": "File not found"})
                    continue
                ok, msg = await asyncio.to_thread(_release_via_smtp, path, eid)
                if ok:
                    processed += 1
                else:
                    errors.append({"email_id": eid, "error": msg})
        except Exception as exc:
            errors.append({"email_id": eid, "error": str(exc)})
    return {"status": "ok", "processed": processed, "errors": errors}


# ── Manual .eml Scanner
@app.get("/api/scan/eml/services")
async def check_eml_services(_=Depends(require_auth)):
    settings = await _get_settings_dict()
    services = {
        "malware": ("http://malware-scanner:8003/health", {}),
        "spam": ("http://spam-filter:8001/health", {}),
    }
    if settings.get("PHISHGUARD_URL"):
        hdrs = {"x-api-key": settings["PHISHGUARD_API_KEY"]} if settings.get("PHISHGUARD_API_KEY") else {}
        services["phishing"] = (settings["PHISHGUARD_URL"].rstrip("/") + "/health", hdrs)
    if settings.get("DYNAMIC_URL"):
        hdrs = {"x-api-key": settings["DYNAMIC_API_KEY"]} if settings.get("DYNAMIC_API_KEY") else {}
        services["dynamic"] = (settings["DYNAMIC_URL"].rstrip("/") + "/api/v1/health", hdrs)

    statuses = {"malware": "offline", "spam": "offline", "phishing": "unconfigured", "dynamic": "unconfigured"}
    async with httpx.AsyncClient(timeout=2.5) as client:
        for name, (url, hdrs) in services.items():
            try:
                r = await client.get(url, headers=hdrs)
                statuses[name] = "online" if r.status_code == 200 else "error"
            except Exception:
                statuses[name] = "offline"
    return statuses


@app.post("/api/scan/eml")
async def scan_eml(file: UploadFile = File(...), _=Depends(require_auth)):
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file")
    start_time = time.time()
    settings = await _get_settings_dict()
    msg = message_from_bytes(content, policy=policy.default)

    headers = {h: str(msg.get(h, "")) for h in ("From", "To", "Subject", "Date", "Message-ID", "Reply-To", "Return-Path")}
    auth_results = str(msg.get("Authentication-Results", "")).lower()
    received_chain = [str(r) for r in msg.get_all("Received", [])]
    header_analysis = {
        "spf": "pass" if "spf=pass" in auth_results else "fail" if "spf=fail" in auth_results else "unknown",
        "dkim": "pass" if "dkim=pass" in auth_results else "fail" if "dkim=fail" in auth_results else "unknown",
        "dmarc": "pass" if "dmarc=pass" in auth_results else "fail" if "dmarc=fail" in auth_results else "unknown",
        "hop_count": len(received_chain),
        "received_chain": received_chain,
        "findings": [],
    }
    plain_text = html_text = ""
    attachments_info = []
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        ct = part.get_content_type()
        disp = str(part.get("Content-Disposition", ""))
        if "attachment" in disp or "inline" in disp or ct not in ("text/plain", "text/html"):
            payload = part.get_payload(decode=True) or b""
            attachments_info.append({
                "filename": part.get_filename() or "unnamed_attachment",
                "content_type": ct,
                "size": len(payload),
                "hash": hashlib.sha256(payload).hexdigest(),
            })
        else:
            decoded = (part.get_payload(decode=True) or b"").decode(part.get_content_charset() or "utf-8", errors="replace")
            if ct == "text/html":
                html_text += decoded
            else:
                plain_text += decoded

    urls = list(set(re.findall(r'https?://[^\s<>"\')\]]+', plain_text + " " + html_text, re.IGNORECASE)))
    email_metadata = {"headers": headers, "header_analysis": header_analysis, "attachments": attachments_info, "urls": urls}

    stages = {}
    final_verdict = "CLEAN"
    async with httpx.AsyncClient(timeout=60.0) as client:
        # 1. Malware Scanner
        try:
            r = await client.post("http://malware-scanner:8003/scan/eml", files={"file": (file.filename, content, "message/rfc822")})
            stages["malware"] = r.json() if r.status_code == 200 else {"overall_verdict": "ERROR", "note": f"HTTP {r.status_code}"}
        except Exception as exc:
            stages["malware"] = {"overall_verdict": "ERROR", "note": str(exc)}

        if stages["malware"].get("overall_verdict") == "MALICIOUS":
            final_verdict = "MALICIOUS"
        else:
            # 2. Phishing (optional external — Hady Hesham)
            phish_url = (settings.get("PHISHGUARD_URL") or "").rstrip("/")
            if settings.get("ENABLE_PHISHING", "").lower() == "true" and phish_url:
                try:
                    hdrs = {"x-api-key": settings["PHISHGUARD_API_KEY"]} if settings.get("PHISHGUARD_API_KEY") else {}
                    r = await client.post(f"{phish_url}/scan", files={"file": (file.filename, content, "message/rfc822")}, headers=hdrs)
                    stages["phishing"] = r.json() if r.status_code == 200 else {"verdict": "SKIPPED", "note": f"HTTP {r.status_code}"}
                except Exception as exc:
                    stages["phishing"] = {"verdict": "SKIPPED", "note": str(exc)}
            else:
                stages["phishing"] = {"verdict": "SKIPPED", "note": "Configure PHISHGUARD_URL in Settings to enable"}

            if stages["phishing"].get("verdict") == "PHISHING":
                final_verdict = "PHISHING"
            else:
                # 3. Dynamic Sandbox (optional external — Hady Hesham)
                dyn_url = (settings.get("DYNAMIC_URL") or "").rstrip("/")
                if settings.get("ENABLE_DYNAMIC", "").lower() == "true" and dyn_url and (attachments_info or urls):
                    try:
                        hdrs = {"x-api-key": settings["DYNAMIC_API_KEY"]} if settings.get("DYNAMIC_API_KEY") else {}
                        sr = await client.post(f"{dyn_url}/api/v1/analyze", files={"file": (file.filename, content, "message/rfc822")}, headers=hdrs, timeout=10.0)
                        if sr.status_code == 200 and sr.json().get("job_id"):
                            job_id = sr.json()["job_id"]
                            stages["dynamic"] = {"verdict": "SKIPPED", "note": "Sandbox timed out"}
                            for _ in range(6):
                                await asyncio.sleep(5)
                                st = await client.get(f"{dyn_url}/api/v1/status/{job_id}", headers=hdrs, timeout=10.0)
                                if st.status_code == 200 and st.json().get("status") == "completed":
                                    d = st.json()
                                    v = "MALICIOUS" if (d.get("is_malware") or str(d.get("risk_level", "")).lower() in ("high", "critical")) else (
                                        "SUSPICIOUS" if (d.get("is_phishing") or str(d.get("risk_level", "")).lower() == "medium") else "CLEAN"
                                    )
                                    stages["dynamic"] = {"verdict": v, "note": d.get("verdict_summary", "Completed"), "raw_report": d}
                                    break
                        else:
                            stages["dynamic"] = {"verdict": "SKIPPED", "note": f"HTTP {sr.status_code}"}
                    except Exception as exc:
                        stages["dynamic"] = {"verdict": "SKIPPED", "note": str(exc)}
                else:
                    stages["dynamic"] = {"verdict": "SKIPPED", "note": "Configure DYNAMIC_URL in Settings to enable"}

                if stages["dynamic"].get("verdict") == "MALICIOUS":
                    final_verdict = "MALICIOUS"
                elif stages["dynamic"].get("verdict") == "SUSPICIOUS":
                    final_verdict = "SUSPICIOUS"
                else:
                    # 4. Spam Filter (Ali Ahmed)
                    try:
                        r = await client.post("http://spam-filter:8001/scan", files={"file": (file.filename, content, "message/rfc822")})
                        stages["spam"] = r.json() if r.status_code == 200 else {"verdict": "ERROR", "note": f"HTTP {r.status_code}"}
                    except Exception as exc:
                        stages["spam"] = {"verdict": "ERROR", "note": str(exc)}
                    if stages["spam"].get("verdict") == "SPAM":
                        final_verdict = "SPAM"

    return {
        "email_metadata": email_metadata,
        "stages": stages,
        "final_verdict": final_verdict,
        "scan_time": round(time.time() - start_time, 3),
    }


@app.get("/{path:path}", response_class=HTMLResponse)
async def serve_html(path: str):
    html_path = os.path.join(os.path.dirname(__file__), "static", "index.html")
    if os.path.exists(html_path):
        return HTMLResponse(open(html_path, encoding="utf-8").read())
    return HTMLResponse("<h1>index.html missing</h1>", status_code=500)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)
