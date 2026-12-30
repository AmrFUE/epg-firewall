"""DNS record generation, live MX/TXT/SPF/DMARC verification, and SMTP connectivity testing."""

import logging
import smtplib
import ssl
import time
from typing import Dict, List

import dns.exception
import dns.resolver

logger = logging.getLogger("EPG-DNS")


def build_required_dns_records(domain_cfg: dict, gateway_hostname: str, gateway_ip: str = "") -> Dict:
    """Return the exact DNS records a customer must add to route mail through this firewall."""
    domain = domain_cfg["domain"]
    gw_host = (gateway_hostname or "mx.your-gateway.example").strip().rstrip(".")
    token = domain_cfg.get("verification_token", "")

    spf_part = f"ip4:{gateway_ip.strip()}" if gateway_ip.strip() else f"a:{gw_host}"
    recommended_spf = f"v=spf1 {spf_part} ~all" if domain_cfg.get("outbound_enabled") else "Keep existing SPF (add gateway IP if outbound relay is enabled)"

    records = [
        {
            "purpose": "Inbound Mail Routing (Required)",
            "type": "MX",
            "host": "@",
            "value": gw_host,
            "priority": 10,
            "ttl": 300,
            "note": "Remove or lower priority of old MX records so all inbound mail hits the firewall first.",
        },
        {
            "purpose": "Domain Ownership Verification",
            "type": "TXT",
            "host": "@",
            "value": token,
            "priority": None,
            "ttl": 300,
            "note": "Proves you control this domain before activating routing changes.",
        },
        {
            "purpose": "Outbound SPF Authorization",
            "type": "TXT",
            "host": "@",
            "value": recommended_spf,
            "priority": None,
            "ttl": 3600,
            "note": "Include your firewall's public IP/hostname if outbound smarthost relay (:587) is enabled.",
        },
        {
            "purpose": "DMARC Policy (Recommended)",
            "type": "TXT",
            "host": "_dmarc",
            "value": f"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}",
            "priority": None,
            "ttl": 3600,
            "note": "Start with p=none for monitoring, then move to p=quarantine or p=reject.",
        },
    ]

    return {
        "domain": domain,
        "gateway_hostname": gw_host,
        "gateway_ip": gateway_ip,
        "destination_host": domain_cfg.get("destination_host", ""),
        "destination_port": domain_cfg.get("destination_port", 25),
        "destination_tls": domain_cfg.get("destination_tls", "starttls"),
        "outbound_smarthost": {
            "enabled": bool(domain_cfg.get("outbound_enabled")),
            "host": gw_host,
            "port": 587,
            "tls": "STARTTLS",
            "username": domain,
            "api_key_prefix": domain_cfg.get("outbound_api_key_prefix", ""),
            "allowed_ips": domain_cfg.get("outbound_allowed_ips", ""),
        },
        "records": records,
    }


def verify_domain_dns(domain: str, verification_token: str, expected_mx_host: str, timeout: float = 5.0) -> Dict:
    """Query live DNS for MX, TXT verification token, SPF, and DMARC records."""
    domain = domain.strip().lower().rstrip(".")
    expected = (expected_mx_host or "").strip().lower().rstrip(".")
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    result = {
        "domain": domain,
        "expected_mx": expected,
        "mx_records": [],
        "mx_verified": False,
        "txt_records": [],
        "txt_verified": False,
        "spf_record": "",
        "dmarc_record": "",
        "errors": [],
    }

    # MX
    try:
        answers = resolver.resolve(domain, "MX")
        mx_list = sorted(
            ({"priority": int(r.preference), "host": str(r.exchange).rstrip(".")} for r in answers),
            key=lambda x: x["priority"],
        )
        result["mx_records"] = mx_list
        if expected:
            result["mx_verified"] = any(m["host"].lower() == expected for m in mx_list)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN) as exc:
        result["errors"].append(f"MX lookup: {type(exc).__name__}")
    except dns.exception.DNSException as exc:
        result["errors"].append(f"MX lookup error: {exc}")

    # TXT (ownership token + SPF)
    try:
        answers = resolver.resolve(domain, "TXT")
        txts = []
        for r in answers:
            joined = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings)
            txts.append(joined)
        result["txt_records"] = txts
        if verification_token:
            result["txt_verified"] = any(verification_token in t for t in txts)
        for t in txts:
            if t.lower().startswith("v=spf1"):
                result["spf_record"] = t
                break
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    except dns.exception.DNSException as exc:
        result["errors"].append(f"TXT lookup error: {exc}")

    # DMARC
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for r in answers:
            joined = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings)
            if "v=dmarc1" in joined.lower():
                result["dmarc_record"] = joined
                break
    except dns.exception.DNSException:
        pass

    return result


def test_smtp_destination(host: str, port: int = 25, tls_mode: str = "starttls", timeout: int = 10) -> Dict:
    """Perform a non-destructive EHLO (+ optional STARTTLS) handshake against a destination mail server."""
    host = (host or "").strip()
    if not host:
        return {"ok": False, "error": "Destination host is empty"}
    t0 = time.time()
    tls_mode = (tls_mode or "starttls").lower()
    ctx = ssl.create_default_context()
    try:
        if tls_mode == "ssl":
            with smtplib.SMTP_SSL(host, int(port), timeout=timeout, context=ctx) as smtp:
                code, banner = smtp.ehlo()
                return {
                    "ok": True,
                    "host": host,
                    "port": int(port),
                    "tls_mode": "ssl",
                    "tls_active": True,
                    "ehlo_code": code,
                    "banner": banner.decode("utf-8", errors="ignore")[:300],
                    "latency_ms": round((time.time() - t0) * 1000, 1),
                }
        with smtplib.SMTP(host, int(port), timeout=timeout) as smtp:
            code, banner = smtp.ehlo()
            tls_active = False
            starttls_supported = smtp.has_extn("starttls")
            if tls_mode == "starttls" and starttls_supported:
                smtp.starttls(context=ctx)
                smtp.ehlo()
                tls_active = True
            return {
                "ok": True,
                "host": host,
                "port": int(port),
                "tls_mode": tls_mode,
                "starttls_supported": starttls_supported,
                "tls_active": tls_active,
                "ehlo_code": code,
                "banner": banner.decode("utf-8", errors="ignore")[:300],
                "latency_ms": round((time.time() - t0) * 1000, 1),
            }
    except Exception as exc:
        return {
            "ok": False,
            "host": host,
            "port": int(port),
            "tls_mode": tls_mode,
            "error": str(exc),
            "latency_ms": round((time.time() - t0) * 1000, 1),
        }


def resolve_mx_hosts(domain: str, timeout: float = 5.0) -> List[str]:
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(domain, "MX")
        return [
            h for _, h in sorted(((int(r.preference), str(r.exchange).rstrip(".")) for r in answers), key=lambda x: x[0])
            if h and h != "."
        ]
    except dns.exception.DNSException:
        pass
    for rdtype in ("A", "AAAA"):
        try:
            if resolver.resolve(domain, rdtype):
                return [domain]
        except dns.exception.DNSException:
            continue
    return []
