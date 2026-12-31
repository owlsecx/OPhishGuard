

from __future__ import annotations
from .knowledge import SECOND_LEVEL
from .knowledge import ABUSED_HOSTS
from .deps import ipaddress, parseaddr
from .config import CONFIG
from .knowledge import _MULTI_SUFFIX

# ═══════════════════════════════════════════════════════════════
# DOMAIN / ADDRESS HELPERS
# ═══════════════════════════════════════════════════════════════

def norm_domain(d: str) -> str:
    d = (d or "").strip().strip(".").lower()
    d = d.strip("<>[]() \t\"'")
    if "@" in d:
        d = d.rsplit("@", 1)[1]
    return d

def registrable(domain: str) -> str:
    """Approximate the registrable domain (eTLD+1) without the PSL."""
    d = norm_domain(domain)
    if not d or is_ip(d):
        return d
    parts = d.split(".")
    # every customer of a hosting service has a name of their own below it
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in ABUSED_HOSTS:
            return ".".join(parts[i - 1:])
    if len(parts) <= 2:
        return d
    if ".".join(parts[-2:]) in _MULTI_SUFFIX or len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def tld_of(domain: str) -> str:
    d = norm_domain(domain)
    return d.rsplit(".", 1)[-1] if "." in d else ""

def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address((s or "").strip("[]"))
        return True
    except ValueError:
        return False

def ip_kind(s: str) -> str:
    """Classify an IP: public / private / loopback / reserved / invalid."""
    try:
        ip = ipaddress.ip_address(s.strip("[]"))
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return "reserved"
    return "public"

def domain_of_addr(addr: str) -> str:
    _, a = parseaddr(addr or "")
    a = a or (addr or "")
    if "@" not in a:
        return ""
    return norm_domain(a.rsplit("@", 1)[1])

def same_org(a: str, b: str) -> bool:
    """Relaxed alignment: same registrable domain."""
    ra, rb = registrable(a), registrable(b)
    return bool(ra) and ra == rb

def idna_decode(domain: str) -> str:
    """Decode punycode labels for display (never raises)."""
    out = []
    for label in norm_domain(domain).split("."):
        if label.startswith("xn--"):
            try:
                out.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                try:
                    out.append(label[4:].encode("ascii").decode("punycode"))
                    continue
                except (UnicodeError, ValueError):
                    pass
        out.append(label)
    return ".".join(out)

def is_trusted(domain: str) -> bool:
    r = registrable(domain)
    return any(r == registrable(t) for t in CONFIG.get("trusted_domains", []) if isinstance(t, str))
