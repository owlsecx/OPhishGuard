

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, html, re, urllib
from .config import CONFIG
from .domains import idna_decode, ip_kind, is_ip, is_trusted, registrable, same_org, tld_of
from .html import html_to_text, parse_html
from .knowledge import ABUSED_HOSTS, SUSPICIOUS_TLDS, URL_SHORTENERS
from .reputation import all_brands, brand_in_text, legit_for_brand, lookalike_check
from .signals import signal

# ═══════════════════════════════════════════════════════════════
# URL ANALYSIS (format only — never fetched)
# ═══════════════════════════════════════════════════════════════

_URL_RE = re.compile(
    r"""(?ix)
    \b(?:(?:https?|ftp|hxxps?)://|www\.)          # scheme or www.
    [^\s<>"'`{}|\\^\[\]]+                          # body
    """)
_DATA_URI_RE = re.compile(r"\bdata:[a-z]+/[a-z0-9.+-]+(;[a-z0-9=-]+)*(;base64)?,", re.I)

def _clean_url(u: str) -> str:
    u = html.unescape(u.strip()).strip("<>\"'")
    while u and u[-1] in ".,;:!?)]}>'\"":
        if u[-1] == ")" and u.count("(") >= u.count(")"):
            break
        u = u[:-1]
    return u

def extract_urls(parsed: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Any]:
    """Collect URLs from HTML anchors/forms/images and from plain text."""
    seen: Dict[str, Dict[str, Any]] = {}
    hp = parse_html(parsed["html"]) if parsed.get("html") else None
    lim = int(CONFIG.get("max_urls", 500))

    def add(url: str, src: str, text: str = "") -> None:
        url = _clean_url(url)
        if not url or len(seen) >= lim:
            return
        if url.lower().startswith(("mailto:", "tel:", "cid:", "#", "sms:")):
            return
        key = url
        if key in seen:
            if text and not seen[key]["text"]:
                seen[key]["text"] = text
            return
        seen[key] = {"url": url, "source": src, "text": text}

    if hp:
        for l in hp.links:
            if l["href"]:
                add(l["href"], "a[href]", l["text"])
        for f in hp.forms:
            if f["action"]:
                add(f["action"], "form[action]")
        for i in hp.images:
            if not i.lower().startswith("cid:"):
                add(i, "img[src]")
        for s in hp.iframes:
            if s:
                add(s, "iframe/embed")
        for mr in hp.meta_refresh:
            m = re.search(r"url\s*=\s*(\S+)", mr, re.I)
            if m:
                add(m.group(1), "meta-refresh")
        for m in _URL_RE.finditer(html_to_text(parsed["html"])):
            add(m.group(0), "html-text")
    for m in _URL_RE.finditer(parsed.get("text", "")):
        add(m.group(0), "text")
    for m in _DATA_URI_RE.finditer((parsed.get("html") or "") + (parsed.get("text") or "")):
        add(m.group(0) + "…", "data-uri")
    return list(seen.values()), hp

def _host_from(url: str) -> Tuple[str, Any]:
    u = url
    if u.lower().startswith("www."):
        u = "http://" + u
    u = re.sub(r"^hxxp", "http", u, flags=re.I)
    try:
        p = urllib.parse.urlsplit(u)
        host = p.hostname or ""
    except ValueError:
        return "", None
    return host.lower(), p

_TEXT_DOMAIN_RE = re.compile(r"(?i)\b((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,})(?:/|\b)")

def analyze_url(rec: Dict[str, Any], sender_domain: str = "") -> Dict[str, Any]:
    url = rec["url"]
    flags: List[Tuple[str, int, str]] = []   # (flag, weight, note)
    low = url.lower()
    if low.startswith("data:"):
        flags.append(("data-uri", 12, "data: URI can embed a whole phishing page"))
        return {**rec, "host": "", "flags": flags, "risk": sum(w for _, w, _ in flags)}
    if low.startswith(("javascript:", "vbscript:")):
        flags.append(("script-uri", 15, "script pseudo-URL"))
        return {**rec, "host": "", "flags": flags, "risk": sum(w for _, w, _ in flags)}
    host, p = _host_from(url)
    if p is None:
        flags.append(("unparseable", 4, "malformed URL"))
        return {**rec, "host": "", "flags": flags, "risk": 4}
    if low.startswith("hxxp"):
        flags.append(("defanged", 0, "defanged URL (already neutralised)"))
    if p.scheme == "http":
        flags.append(("http", 2, "plain HTTP (no TLS)"))
    if is_ip(host):
        flags.append(("ip-literal", 12, f"raw IP address host ({ip_kind(host)})"))
    elif re.fullmatch(r"\d+", host or "") or re.fullmatch(r"0x[0-9a-f]+", host or ""):
        flags.append(("ip-obfuscated", 14, "decimal/hex encoded IP host"))
    netloc = p.netloc
    if "@" in netloc:
        flags.append(("userinfo-@", 14, f"'@' in authority — real host is '{host}'"))
    if p.port and p.port not in (80, 443, 8080, 8443):
        flags.append(("odd-port", 4, f"non-standard port {p.port}"))
    if any(l.startswith("xn--") for l in host.split(".")):
        flags.append(("punycode", 10, f"IDN host shows as '{idna_decode(host)}'"))
    if host and not host.isascii():
        flags.append(("unicode-host", 10, "non-ASCII hostname"))
    reg = registrable(host)
    if reg in URL_SHORTENERS or host in URL_SHORTENERS:
        flags.append(("shortener", 7, "URL shortener hides the destination"))
    if reg in ABUSED_HOSTS or any(host.endswith("." + a) or host == a for a in ABUSED_HOSTS):
        flags.append(("free-hosting", 6, "free hosting / tunnel / form platform"))
    if host and not is_ip(host):
        sub = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
        if sub.count(".") >= 3:
            flags.append(("deep-subdomain", 5, f"{sub.count('.') + 1} subdomain levels"))
        if tld_of(host) in SUSPICIOUS_TLDS:
            flags.append(("suspicious-tld", 5, f".{tld_of(host)} is a high-abuse TLD"))
        if host.count("-") >= 4:
            flags.append(("hyphens", 3, "many hyphens in hostname"))
        la = lookalike_check(host)
        if la:
            flags.append(("lookalike", 18, f"imitates {la[0]['legit']} ({la[0]['technique']})"))
    if len(url) > 200:
        flags.append(("long-url", 2, f"{len(url)} chars"))
    path_q = (p.path or "") + "?" + (p.query or "")
    if re.search(r"(login|signin|verify|account|secure|update|webscr|banking|password|"
                 r"wp-admin|wp-includes|confirm|unlock|auth)", path_q, re.I) and not is_trusted(host):
        flags.append(("cred-path", 3, "credential-themed path"))
    if re.search(r"(https?%3a%2f%2f|=https?://|redirect=|url=|next=|goto=|dest=|r=http)", url, re.I):
        flags.append(("open-redirect", 5, "embedded redirect target in query"))
    if re.search(r"\.(exe|scr|zip|rar|iso|img|js|hta|msi|apk|vbs|bat|docm|xlsm|lnk)(\?|$)", p.path or "", re.I):
        flags.append(("file-download", 10, "links directly to a risky file type"))
    if "%" in (p.netloc or "") or re.search(r"%[0-9a-f]{2}.*%[0-9a-f]{2}.*%[0-9a-f]{2}", p.path or "", re.I):
        flags.append(("encoded", 3, "percent-encoding obfuscation"))
    # anchor text vs href mismatch
    text = rec.get("text", "") or ""
    if text:
        m = _TEXT_DOMAIN_RE.search(text)
        if m:
            th, _ = _host_from(m.group(1) if "://" in m.group(1) else "http://" + m.group(1))
            if th and host and not same_org(th, host):
                flags.append(("text-mismatch", 20,
                              f"link text shows '{th}' but goes to '{host}'"))
        tb = brand_in_text(text)
        brands = all_brands()
        for b in tb:
            if host and not legit_for_brand(host, b, brands) and reg not in URL_SHORTENERS:
                flags.append(("brand-text", 6, f"link text mentions {b}, target is {host}"))
                break
    if sender_domain and host and same_org(host, sender_domain):
        flags.append(("same-as-sender", 0, "same organisation as sender"))
    if host and is_trusted(host):
        flags = [f for f in flags if f[0] in ("text-mismatch", "userinfo-@")]
        flags.append(("trusted", 0, "trusted domain"))
    return {**rec, "host": host, "registrable": reg, "flags": flags,
            "risk": max(0, sum(w for _, w, _ in flags))}

def analyze_urls(parsed: Dict[str, Any], idn: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Any]:
    sig: List[Dict[str, Any]] = []
    recs, hp = extract_urls(parsed)
    fd = idn.get("from_domain", "")
    urls = [analyze_url(r, fd) for r in recs]
    data = {"count": len(urls), "urls": urls,
            "hosts": sorted({u["host"] for u in urls if u.get("host")})}
    if not urls:
        return sig, data, hp
    # aggregate per flag type → one signal each (strongest example as evidence)
    agg: Dict[str, List[Tuple[int, str, str]]] = {}
    for u in urls:
        for f, w, note in u["flags"]:
            agg.setdefault(f, []).append((w, note, u["url"]))
    titles = {
        "text-mismatch": ("URL-MISMATCH", "high", "Link text and real destination differ"),
        "userinfo-@":    ("URL-AT", "high", "URL uses '@' to disguise the real host"),
        "ip-literal":    ("URL-IP", "high", "Link points to a raw IP address"),
        "ip-obfuscated": ("URL-IPOBF", "high", "Link uses an obfuscated (decimal/hex) IP"),
        "lookalike":     ("URL-LOOKALIKE", "critical", "Link to a brand-lookalike domain"),
        "punycode":      ("URL-PUNY", "medium", "Punycode / IDN link host"),
        "unicode-host":  ("URL-UNI", "medium", "Non-ASCII link host"),
        "shortener":     ("URL-SHORT", "medium", "URL shortener hides the destination"),
        "free-hosting":  ("URL-FREEHOST", "medium", "Link to free hosting / tunnelling service"),
        "deep-subdomain": ("URL-DEEPSUB", "low", "Excessive subdomain depth in link"),
        "suspicious-tld": ("URL-TLD", "low", "Link to a high-abuse TLD"),
        "data-uri":      ("URL-DATA", "high", "data: URI in message"),
        "script-uri":    ("URL-JS", "critical", "javascript:/vbscript: link"),
        "file-download": ("URL-FILE", "high", "Link downloads a risky file type"),
        "open-redirect": ("URL-REDIRECT", "medium", "Link abuses a redirect parameter"),
        "cred-path":     ("URL-CREDPATH", "low", "Credential-themed URL path"),
        "odd-port":      ("URL-PORT", "low", "Link uses a non-standard port"),
        "brand-text":    ("URL-BRANDTEXT", "medium", "Link text names a brand the target does not belong to"),
        "encoded":       ("URL-ENC", "low", "Percent-encoding obfuscation in link"),
        "hyphens":       ("URL-HYPHEN", "low", "Hyphen-heavy link hostname"),
        "http":          ("URL-HTTP", "low", "Unencrypted http:// link"),
        "long-url":      ("URL-LONG", "info", "Very long URL"),
    }
    for f, items in agg.items():
        if f not in titles:
            continue
        sid, sev, title = titles[f]
        items.sort(key=lambda x: -x[0])
        w = items[0][0] + min(len(items) - 1, 3)  # small bump for repetition
        if f == "http" and len(items) < len(urls):
            w = items[0][0]
        sig.append(signal("urls", sid, w, sev, f"{title} ({len(items)})",
                          items[0][1], items[0][2]))
    hosts = data["hosts"]
    ext = [h for h in hosts if fd and not same_org(h, fd)]
    if fd and hosts and len(ext) == len(hosts) and len(hosts) >= 1 and not any(
            same_org(h, fd) for h in hosts):
        sig.append(signal("urls", "URL-NOSELF", 3, "low", "No link points to the sender's own domain",
                          "Legitimate brand mail usually links to its own site.",
                          ", ".join(hosts[:5])))
    if hosts and all(fd and same_org(h, fd) for h in hosts):
        sig.append(signal("urls", "URL-ALLSELF", -3, "good", "All links stay on the sender's domain", "",
                          registrable(fd)))
    return sig, data, hp
