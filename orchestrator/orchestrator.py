"""
EPG Pipeline Orchestrator
==========================
Consumes queued inbound & outbound email jobs from Redis (`epg:queue`),
evaluates configured detection layers, enforces per-domain security policies,
stores scan logs + quarantine copies, and writes verdicts back for the SMTP gateway.

Detection layers:
  1. Static Malware Scanner  (internal microservice: MALWARE_URL)
  2. Phishing Filter         (optional external API: PHISHGUARD_URL — made by Hady Hesham)
  3. Dynamic Sandbox         (optional external API: DYNAMIC_URL    — made by Hady Hesham)
  4. Spam Filter             (internal microservice: SPAM_URL       — made by Ali Ahmed)

Zero hardcoded external IPs, ngrok URLs, or API keys: all optional external
endpoints and credentials are loaded from environment variables or live
Redis settings (`epg:settings`) edited via the Admin Dashboard.
"""

import json
import logging
import os
import shutil
import time
from datetime import datetime
from typing import Dict

import redis
import requests

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [ORCHESTRATOR] %(levelname)s %(message)s",
)
logger = logging.getLogger("EPG-Orchestrator")

# ── Internal service defaults
SPAM_URL = os.environ.get("SPAM_URL", "http://spam-filter:8001").rstrip("/")
MALWARE_URL = os.environ.get("MALWARE_URL", "http://malware-scanner:8003").rstrip("/")

# ── Optional external services (configured via dashboard Settings or .env)
ENV_PHISHGUARD_URL = os.environ.get("PHISHGUARD_URL", "").rstrip("/")
ENV_PHISHGUARD_API_KEY = os.environ.get("PHISHGUARD_API_KEY", "").strip()
ENV_DYNAMIC_URL = os.environ.get("DYNAMIC_URL", "").rstrip("/")
ENV_DYNAMIC_API_KEY = os.environ.get("DYNAMIC_API_KEY", "").strip()
ENV_ENABLE_PHISHING = os.environ.get("ENABLE_PHISHING", "false").lower() == "true"
ENV_ENABLE_DYNAMIC = os.environ.get("ENABLE_DYNAMIC", "false").lower() == "true"
ENV_ENABLE_SPAM = os.environ.get("ENABLE_SPAM", "true").lower() == "true"
ENV_ENABLE_MALWARE = os.environ.get("ENABLE_MALWARE", "true").lower() == "true"
DYNAMIC_POLL_TIMEOUT = int(os.environ.get("DYNAMIC_POLL_TIMEOUT", "120"))

# ── Redis & Storage
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.environ.get("REDIS_PASSWORD", "") or None
QUARANTINE_DIR = os.environ.get("QUARANTINE_DIR", "/data/quarantine")

QUEUE_REDIS_KEY = "epg:queue"
RESULT_PREFIX = "epg:result:"
SETTINGS_REDIS_KEY = "epg:settings"


def _to_bool(val, default: bool) -> bool:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("true", "1", "yes", "on")


def _policy_to_action(policy: str, default: str = "BLOCKED") -> str:
    mapping = {
        "block": "BLOCKED",
        "quarantine": "QUARANTINED",
        "tag": "TAGGED",
        "deliver": "DELIVERED",
    }
    return mapping.get((policy or "").strip().lower(), default)


class EPGOrchestrator:
    def __init__(self):
        self.redis = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            password=REDIS_PASSWORD,
            decode_responses=True,
            socket_timeout=10,
            socket_connect_timeout=5,
        )
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        logger.info("EPG Orchestrator initialized (queue=%s)", QUEUE_REDIS_KEY)

    def _get_runtime_config(self) -> Dict:
        """Load live settings from Redis so dashboard changes apply without restart."""
        cfg = {
            "enable_malware": ENV_ENABLE_MALWARE,
            "enable_phishing": ENV_ENABLE_PHISHING,
            "enable_dynamic": ENV_ENABLE_DYNAMIC,
            "enable_spam": ENV_ENABLE_SPAM,
            "malware_url": MALWARE_URL,
            "spam_url": SPAM_URL,
            "phishguard_url": ENV_PHISHGUARD_URL,
            "phishguard_api_key": ENV_PHISHGUARD_API_KEY,
            "dynamic_url": ENV_DYNAMIC_URL,
            "dynamic_api_key": ENV_DYNAMIC_API_KEY,
        }
        try:
            raw = self.redis.get(SETTINGS_REDIS_KEY)
            if raw:
                s = json.loads(raw)
                cfg["enable_malware"] = _to_bool(s.get("ENABLE_MALWARE"), cfg["enable_malware"])
                cfg["enable_phishing"] = _to_bool(s.get("ENABLE_PHISHING"), cfg["enable_phishing"])
                cfg["enable_dynamic"] = _to_bool(s.get("ENABLE_DYNAMIC"), cfg["enable_dynamic"])
                cfg["enable_spam"] = _to_bool(s.get("ENABLE_SPAM"), cfg["enable_spam"])
                if s.get("PHISHGUARD_URL"):
                    cfg["phishguard_url"] = s["PHISHGUARD_URL"].strip().rstrip("/")
                if "PHISHGUARD_API_KEY" in s:
                    cfg["phishguard_api_key"] = (s.get("PHISHGUARD_API_KEY") or "").strip()
                if s.get("DYNAMIC_URL"):
                    cfg["dynamic_url"] = s["DYNAMIC_URL"].strip().rstrip("/")
                if "DYNAMIC_API_KEY" in s:
                    cfg["dynamic_api_key"] = (s.get("DYNAMIC_API_KEY") or "").strip()
        except Exception as exc:
            logger.warning("Could not read live settings from Redis: %s", exc)
        return cfg

    def process_email(self, eml_path: str, job: dict) -> dict:
        start_time = time.time()
        envelope = job.get("envelope", {})
        direction = job.get("direction") or envelope.get("direction", "inbound")
        domain = job.get("domain") or envelope.get("domain", "")
        policy = job.get("domain_policy", {})
        email_id = envelope.get("message_id", f"email_{int(time.time())}")
        cfg = self._get_runtime_config()

        log_entry = {
            "email_id": email_id,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "direction": direction,
            "domain": domain,
            "from_email": envelope.get("from", ""),
            "to_email": envelope.get("to", []),
            "stages": {},
            "final_verdict": "CLEAN",
            "action": "DELIVERED",
        }

        logger.info("[%s] Scanning %s mail for domain=%s (%s -> %s)",
                    email_id[:8], direction.upper(), domain, envelope.get("from"), envelope.get("to"))

        # ── Stage 1: Static Malware Scanner (internal)
        has_items_to_scan = False
        malware_is_suspicious = False
        if cfg["enable_malware"]:
            malware_res = self._call_malware(cfg["malware_url"], eml_path)
            log_entry["stages"]["malware"] = malware_res
            verdict = str(malware_res.get("overall_verdict", "CLEAN")).upper()
            if verdict == "MALICIOUS":
                log_entry["final_verdict"] = "MALICIOUS"
                log_entry["action"] = _policy_to_action(policy.get("malware_action"), "BLOCKED")
                log_entry["block_reason"] = malware_res.get("note") or "Static malware detection triggered"
                self._quarantine(eml_path, email_id, "malware")
                return self._finalize(log_entry, start_time)
            has_items_to_scan = bool(malware_res.get("has_attachments") or malware_res.get("has_urls"))
            malware_is_suspicious = verdict == "SUSPICIOUS"
        else:
            log_entry["stages"]["malware"] = {"overall_verdict": "SKIPPED", "note": "Disabled in settings"}

        # ── Stage 2: External Phishing Detection (Hady Hesham's standalone PhishGuard service)
        if cfg["enable_phishing"] and cfg["phishguard_url"]:
            phish_res = self._call_phishguard(cfg["phishguard_url"], cfg["phishguard_api_key"], eml_path, email_id)
            log_entry["stages"]["phishing"] = phish_res
            if str(phish_res.get("verdict", "")).upper() == "PHISHING":
                log_entry["final_verdict"] = "PHISHING"
                log_entry["action"] = _policy_to_action(policy.get("phishing_action"), "BLOCKED")
                log_entry["block_reason"] = phish_res.get("note") or "Detected as phishing"
                self._quarantine(eml_path, email_id, "phishing")
                return self._finalize(log_entry, start_time)
        else:
            reason = "Not configured (set PHISHGUARD_URL in Settings)" if cfg["enable_phishing"] else "Disabled in settings"
            log_entry["stages"]["phishing"] = {"verdict": "SKIPPED", "note": reason}

        # ── Stage 3: External Dynamic Sandbox (Hady Hesham's standalone Dynamic-Sandbox service)
        dynamic_skipped = True
        if cfg["enable_dynamic"] and cfg["dynamic_url"] and (has_items_to_scan or malware_is_suspicious):
            dyn_res = self._call_dynamic(cfg["dynamic_url"], cfg["dynamic_api_key"], eml_path, email_id)
            log_entry["stages"]["dynamic"] = dyn_res
            dyn_verdict = str(dyn_res.get("verdict", "SKIPPED")).upper()
            if dyn_verdict == "MALICIOUS":
                log_entry["final_verdict"] = "MALICIOUS"
                log_entry["action"] = _policy_to_action(policy.get("malware_action"), "BLOCKED")
                log_entry["block_reason"] = dyn_res.get("note") or "Dynamic sandbox detected malicious behavior"
                self._quarantine(eml_path, email_id, "dynamic")
                return self._finalize(log_entry, start_time)
            if dyn_verdict == "SUSPICIOUS":
                log_entry["final_verdict"] = "SUSPICIOUS"
                log_entry["action"] = "QUARANTINED"
                log_entry["block_reason"] = dyn_res.get("note") or "Dynamic sandbox flagged suspicious behavior"
                self._quarantine(eml_path, email_id, "dynamic")
                return self._finalize(log_entry, start_time)
            if dyn_verdict != "SKIPPED":
                dynamic_skipped = False
        else:
            note = "No attachments/URLs to analyze" if (cfg["enable_dynamic"] and cfg["dynamic_url"]) else (
                "Not configured (set DYNAMIC_URL in Settings)" if cfg["enable_dynamic"] else "Disabled in settings"
            )
            log_entry["stages"]["dynamic"] = {"verdict": "SKIPPED", "note": note}

        # ── Stage 4: Spam Filter (internal — made by Ali Ahmed)
        if cfg["enable_spam"]:
            spam_res = self._call_spam(cfg["spam_url"], eml_path)
            log_entry["stages"]["spam"] = spam_res
            if str(spam_res.get("verdict", "")).upper() == "SPAM":
                log_entry["final_verdict"] = "SPAM"
                log_entry["action"] = _policy_to_action(policy.get("spam_action"), "TAGGED")
                log_entry["block_reason"] = spam_res.get("note") or "Detected as spam"
                self._quarantine(eml_path, email_id, "spam")
                return self._finalize(log_entry, start_time)
        else:
            log_entry["stages"]["spam"] = {"verdict": "SKIPPED", "note": "Disabled in settings"}

        # If static scanner was suspicious and no sandbox verdict cleared it, hold for SOC review
        if malware_is_suspicious and dynamic_skipped:
            log_entry["final_verdict"] = "SUSPICIOUS"
            log_entry["action"] = "QUARANTINED"
            log_entry["block_reason"] = "Static scanner flagged as suspicious; held for manual review."
            self._quarantine(eml_path, email_id, "malware_suspicious")
            return self._finalize(log_entry, start_time)

        log_entry["final_verdict"] = "CLEAN"
        log_entry["action"] = "DELIVERED"
        return self._finalize(log_entry, start_time)

    def _call_malware(self, base_url: str, eml_path: str) -> dict:
        try:
            with open(eml_path, "rb") as f:
                r = requests.post(
                    f"{base_url}/scan/eml",
                    files={"file": (os.path.basename(eml_path), f, "message/rfc822")},
                    timeout=120,
                )
            if r.status_code == 200:
                return r.json()
            return {"overall_verdict": "ERROR", "note": f"Malware scanner returned HTTP {r.status_code}"}
        except Exception as exc:
            logger.error("Malware scanner error: %s", exc)
            return {"overall_verdict": "ERROR", "note": f"Malware scanner unreachable: {exc}"}

    def _call_spam(self, base_url: str, eml_path: str) -> dict:
        try:
            with open(eml_path, "rb") as f:
                r = requests.post(
                    f"{base_url}/scan",
                    files={"file": (os.path.basename(eml_path), f, "message/rfc822")},
                    timeout=120,
                )
            if r.status_code == 200:
                return r.json()
            return {"verdict": "ERROR", "note": f"Spam filter returned HTTP {r.status_code}"}
        except Exception as exc:
            logger.error("Spam filter error: %s", exc)
            return {"verdict": "ERROR", "note": f"Spam filter unreachable: {exc}"}

    def _call_phishguard(self, base_url: str, api_key: str, eml_path: str, email_id: str) -> dict:
        headers = {}
        if api_key:
            headers["x-api-key"] = api_key
        try:
            with open(eml_path, "rb") as f:
                r = requests.post(
                    f"{base_url}/scan",
                    files={"file": (os.path.basename(eml_path), f, "message/rfc822")},
                    headers=headers,
                    timeout=120,
                )
            if r.status_code != 200:
                return {"verdict": "SKIPPED", "note": f"Phishing service returned HTTP {r.status_code}"}
            return r.json()
        except Exception as exc:
            logger.warning("[%s] Phishing service unreachable: %s", email_id[:8], exc)
            return {"verdict": "SKIPPED", "note": f"Phishing service unreachable: {exc}"}

    def _call_dynamic(self, base_url: str, api_key: str, eml_path: str, email_id: str) -> dict:
        headers = {}
        if api_key:
            headers["x-api-key"] = api_key
        try:
            with open(eml_path, "rb") as f:
                submit_r = requests.post(
                    f"{base_url}/api/v1/analyze",
                    files={"file": (os.path.basename(eml_path), f, "message/rfc822")},
                    headers=headers,
                    timeout=10,
                )
            if submit_r.status_code != 200:
                return {"verdict": "SKIPPED", "note": f"Sandbox submit returned HTTP {submit_r.status_code}"}

            job_id = submit_r.json().get("job_id")
            if not job_id:
                return {"verdict": "SKIPPED", "note": "Sandbox did not return job_id"}

            max_attempts = max(1, DYNAMIC_POLL_TIMEOUT // 5)
            for _ in range(max_attempts):
                time.sleep(5)
                status_r = requests.get(
                    f"{base_url}/api/v1/status/{job_id}",
                    headers=headers,
                    timeout=10,
                )
                if status_r.status_code != 200:
                    continue
                data = status_r.json()
                status = data.get("status")
                if status == "completed":
                    risk = str(data.get("risk_level", "low")).lower()
                    verdict = "CLEAN"
                    if data.get("is_malware") or risk in ("high", "critical"):
                        verdict = "MALICIOUS"
                    elif data.get("is_phishing") or risk == "medium":
                        verdict = "SUSPICIOUS"
                    return {
                        "verdict": verdict,
                        "note": data.get("verdict_summary", "Completed"),
                        "raw_report": data,
                    }
                if status == "failed":
                    return {"verdict": "ERROR", "note": "Sandbox job failed", "raw_report": data}

            return {"verdict": "SKIPPED", "note": f"Sandbox timed out after {DYNAMIC_POLL_TIMEOUT}s"}
        except Exception as exc:
            logger.warning("[%s] Dynamic sandbox unreachable: %s", email_id[:8], exc)
            return {"verdict": "SKIPPED", "note": f"Sandbox unreachable: {exc}"}

    def _quarantine(self, eml_path: str, email_id: str, reason: str):
        dest_dir = os.path.join(QUARANTINE_DIR, reason)
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, f"{email_id}.eml")
        shutil.copy2(eml_path, dest)
        logger.info("[%s] Stored in quarantine: %s", email_id[:8], dest)

    def _finalize(self, log_entry: dict, start_time: float) -> dict:
        log_entry["scan_time"] = round(time.time() - start_time, 3)
        try:
            self.redis.set(f"scan_log:{log_entry['email_id']}", json.dumps(log_entry), ex=86400 * 30)
            self.redis.lpush("scan_log_list", json.dumps(log_entry))
            self.redis.ltrim("scan_log_list", 0, 9999)
        except Exception as exc:
            logger.error("Failed to persist scan log: %s", exc)
        logger.info("[%s] Final verdict=%s action=%s (%.2fs)",
                    log_entry["email_id"][:8], log_entry["final_verdict"], log_entry["action"], log_entry["scan_time"])
        return log_entry

    def listen(self):
        logger.info("Listening on Redis queue '%s'...", QUEUE_REDIS_KEY)
        while True:
            try:
                item = self.redis.blpop(QUEUE_REDIS_KEY, timeout=5)
                if not item:
                    continue
                _, job_data = item
                job = json.loads(job_data)
                eml_path = job.get("eml_path")
                envelope = job.get("envelope", {})
                message_id = envelope.get("message_id", "")

                if not (eml_path and os.path.exists(eml_path)):
                    logger.warning("EML file missing: %s", eml_path)
                    continue

                try:
                    result = self.process_email(eml_path, job)
                    if message_id:
                        self.redis.set(f"{RESULT_PREFIX}{message_id}", json.dumps(result), ex=300)
                finally:
                    # Remove transient queue copy (quarantine keeps its own copy)
                    try:
                        os.remove(eml_path)
                    except OSError:
                        pass
            except KeyboardInterrupt:
                logger.info("Shutting down orchestrator.")
                break
            except redis.exceptions.TimeoutError:
                continue
            except redis.exceptions.ConnectionError:
                logger.warning("Redis connection dropped; retrying in 2s...")
                time.sleep(2)
            except Exception as exc:
                logger.error("Queue processing error: %s", exc)
                time.sleep(1)


if __name__ == "__main__":
    EPGOrchestrator().listen()
