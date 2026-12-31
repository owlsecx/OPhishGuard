

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, ipaddress, re, urllib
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
_DATA_URI_RE = re.compile(r"\bdata:(?!image/(?!svg)|font/|audio/|video/)[a-z]+/[a-z0-9.+-]+(;[a-z0-9=-]+)*(;base64)?,", re.I)

def _clean_url(u: str) -> str:
    u = _as_browser(u.strip().strip("<>\"'"))
    while u and u[-1] in ".,;:!?)]}>'\"":
        if u[-1] == ")" and u.count("(") >= u.count(")"):
            break
        u = u[:-1]
    return u

def extract_urls(parsed: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Any, int]:
    """Collect URLs from HTML anchors/forms/images and from plain text."""
    seen: Dict[str, Dict[str, Any]] = {}
    dropped = set()
    hp = parse_html(parsed["html"]) if parsed.get("html") else None
    lim = int(CONFIG.get("max_urls", 500))

    def add(url: str, src: str, text: str = "") -> None:
        url = _clean_url(url)
        if not url or url.lower().startswith(("mailto:", "tel:", "cid:", "#", "sms:", "data:image/")):
            return
        key = url
        if key not in seen and len(seen) >= lim:
            dropped.add(key)
            return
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
    return list(seen.values()), hp, len(dropped)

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
    return host.lower().rstrip("."), p

def _as_browser(url: str) -> str:
    """The address a browser opens: line breaks dropped, "https:\\\\host" repaired."""
    url = re.sub(r"[\t\r\n]", "", url).strip()
    m = re.match(r"(https?:|ftp:|(?=[/\\]{2}))[/\\]*", url, re.I)
    if not m:
        return url
    cut = re.search(r"[?#]", url)
    end = cut.start() if cut else len(url)
    return (m.group(1) or "https:") + "//" + url[m.end():end].replace("\\", "/") + url[end:]

def _odd_ip(host: str) -> str:
    """Address behind "2130706433", "0x7f.1" or "0177.0.0.1", "" for any other host."""
    parts = host.split(".")
    if len(parts) > 4 or is_ip(host) or not all(re.fullmatch(r"0x[0-9a-f]+|\d+", x) for x in parts):
        return ""
    try:
        nums = [int(x, 16) if x.startswith("0x") else int(x, 8) if x[0] == "0" and len(x) > 1 else int(x) for x in parts]
        value = nums[-1] + sum(n << (24 - 8 * i) for i, n in enumerate(nums[:-1]))
        return str(ipaddress.IPv4Address(value)) if max(nums[:-1], default=0) < 256 else ""
    except ValueError:
        return ""

_TEXT_DOMAIN_RE = re.compile(r"(?i)(?<![@\w.-])(https?://|www\.)?((?:[a-z0-9-]+\.)+([a-z]{2,}))(?![\w@-])")
_FILE_ENDINGS = {"js", "py", "md", "sh", "pl", "rs", "so", "ps", "cs", "ts", "db", "gz", "cc", "mk", "st"}
_TEXT_TLDS = {"com", "net", "org", "edu", "gov", "mil", "int", "info", "biz"}

def _shown_host(text: str) -> str:
    """The host a link text claims to lead to; "invoice.pdf" and "Node.js" are none."""
    for start, name, tld in _TEXT_DOMAIN_RE.findall(text):
        tld = tld.lower()
        if start or tld in _TEXT_TLDS or len(tld) == 2 and tld not in _FILE_ENDINGS:
            return name.lower()
    return ""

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
    if low.startswith(("http:", "hxxp:")):
        flags.append(("http", 2, "plain HTTP (no TLS)"))
    if is_ip(host):
        flags.append(("ip-literal", 12, f"raw IP address host ({ip_kind(host)})"))
    elif _odd_ip(host):
        flags.append(("ip-obfuscated", 14, f"decimal/hex/octal form of {_odd_ip(host)}"))
    netloc = p.netloc
    if "@" in netloc:
        flags.append(("userinfo-@", 14, f"'@' in authority — real host is '{host}'"))
    try:
        if p.port and p.port not in (80, 443, 8080, 8443):
            flags.append(("odd-port", 4, f"non-standard port {p.port}"))
    except ValueError:
        flags.append(("odd-port", 4, "impossible port"))
    if any(l.startswith("xn--") for l in host.split(".")):
        flags.append(("punycode", 10, f"IDN host shows as '{idna_decode(host)}'"))
    if host and not host.isascii():
        flags.append(("unicode-host", 10, "non-ASCII hostname"))
    reg = registrable(host)
    if reg in URL_SHORTENERS or host in URL_SHORTENERS:
        flags.append(("shortener", 7, "URL shortener hides the destination"))
    if reg in ABUSED_HOSTS or any(host.endswith("." + a) or host == a for a in ABUSED_HOSTS):
        flags.append(("free-hosting", 6, "free hosting / tunnel / form platform"))
    if host and not is_ip(host) and not _odd_ip(host):
        sub = host[: -len(reg)].rstrip(".") if reg and host.endswith(reg) else ""
        if sub.count(".") >= 3:
            flags.append(("deep-subdomain", 5, f"{sub.count('.') + 1} subdomain levels"))
        if tld_of(host) in SUSPICIOUS_TLDS:
            flags.append(("suspicious-tld", 5, f".{tld_of(host)} is a high-abuse TLD"))
        if host.count("-") >= 4:
            flags.append(("hyphens", 3, "many hyphens in hostname"))
        la = lookalike_check(host)
        if la:
            flags.append(("lookalike", 5 if la[0]["technique"].startswith("brand in") else 18, f"imitates {la[0]['legit']} ({la[0]['technique']})"))
    if len(url) > 200:
        flags.append(("long-url", 2, f"{len(url)} chars"))
    path_q = (p.path or "") + "?" + (p.query or "")
    if re.search(r"(?<![a-z])(log-?in|sign-?in|verify|accounts?|secure|update|webscr|banking|password|"
                 r"wp-admin|wp-includes|confirm|unlock|auth)(?![a-z])", path_q, re.I) and not is_trusted(host):
        flags.append(("cred-path", 3, "credential-themed path"))
    inner = re.search(r"=(?:https?(?:://|%3a%2f%2f)|//|%2f%2f)([^/?#&%\s]+)", url, re.I)
    if inner and not same_org(_host_from("http://" + inner.group(1))[0], host):
        flags.append(("open-redirect", 5, "embedded redirect target in query"))
    if re.search(r"\.(exe|scr|zip|rar|iso|img|js|hta|msi|apk|vbs|bat|docm|xlsm|lnk)(\?|$)", p.path or "", re.I):
        flags.append(("file-download", 10, "links directly to a risky file type"))
    if "%" in (p.netloc or "") or len(re.findall(r"%(?:3[0-9]|[46][1-9a-f]|[57][0-9a])", p.path or "", re.I)) > 2:
        flags.append(("encoded", 3, "plain letters or digits written as %xx"))
    # anchor text vs href mismatch
    text = rec.get("text", "") or ""
    if text:
        th = _shown_host(text)
        if th and host and not same_org(th, host):
            if sender_domain and same_org(th, sender_domain):       # newsletters count clicks that way
                flags.append(("text-other-host", 5, f"link text shows the sender's '{th}' but goes through '{host}'"))
            else:
                flags.append(("text-mismatch", 20, f"link text shows '{th}' but goes to '{host}'"))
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
    recs, hp, dropped = extract_urls(parsed)
    fd = idn.get("from_domain", "")
    urls = [analyze_url(r, fd) for r in recs]
    data = {"count": len(urls), "urls": urls,
            "hosts": sorted({u["host"] for u in urls if u.get("host")})}
    data["notes"] = [f"{dropped} more links were not judged (setting max_urls)"] if dropped else []
    if hp is not None and hp.broken:
        data["notes"].append(hp.broken)
    if not urls:
        return sig, data, hp
    # aggregate per flag type → one signal each (strongest example as evidence)
    agg: Dict[str, List[Tuple[int, str, str]]] = {}
    for u in urls:
        for f, w, note in u["flags"]:
            agg.setdefault(f, []).append((w, note, u["url"]))
    titles = {
        "text-mismatch": ("URL-MISMATCH", "high", "Link text and real destination differ"),
        "text-other-host": ("URL-DETOUR", "low", "Link to the sender's site leads through another host"),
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
        if f == "lookalike" and items[0][0] < 18:
            sev, title = "low", "A brand's name stands in a subdomain of another site"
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
