"""DNS, MX resolution, and IP allowlist helpers for the EPG SMTP gateway."""

import ipaddress
import logging
from typing import List

import dns.exception
import dns.resolver

logger = logging.getLogger("EPG-Gateway.DNS")


def extract_domain(address: str) -> str:
    """Extract lowercase domain part from an email address."""
    if not address:
        return ""
    addr = address.strip().strip("<>")
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(".")


def ip_in_allowlist(client_ip: str, allowlist_str: str) -> bool:
    """Check whether client_ip matches any comma/newline separated IP or CIDR entry."""
    if not client_ip or not allowlist_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False

    raw_entries = allowlist_str.replace("\n", ",").split(",")
    for entry in raw_entries:
        token = entry.strip()
        if not token:
            continue
        try:
            if "/" in token:
                if ip_obj in ipaddress.ip_network(token, strict=False):
                    return True
            else:
                if ip_obj == ipaddress.ip_address(token):
                    return True
        except ValueError:
            logger.warning("Ignoring invalid allowlist entry: %s", token)
    return False


def resolve_mx_hosts(domain: str, timeout: float = 5.0) -> List[str]:
    """
    Resolve public MX hosts for outbound delivery ordered by priority.
    Falls back to A/AAAA per RFC 5321 Section 5.1 if no MX record exists.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    try:
        answers = resolver.resolve(domain, "MX")
        records = sorted(
            ((int(r.preference), str(r.exchange).rstrip(".")) for r in answers),
            key=lambda x: x[0],
        )
        hosts = [host for _, host in records if host and host != "."]
        if hosts:
            return hosts
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    except dns.exception.DNSException as exc:
        logger.warning("MX lookup failed for %s: %s", domain, exc)

    # RFC 5321 fallback: if no MX record, attempt direct A/AAAA delivery.
    for rdtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(domain, rdtype)
            if answers:
                return [domain]
        except dns.exception.DNSException:
            continue

    return []
