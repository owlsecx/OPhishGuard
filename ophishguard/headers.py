

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, datetime, getaddresses, parseaddr, parsedate_to_datetime, re, timezone
from .config import CONFIG
from .domains import domain_of_addr, ip_kind, is_ip, same_org
from .knowledge import FREEMAIL
from .parser import decode_hdr, hall, hget
from .signals import signal

# ═══════════════════════════════════════════════════════════════
# HEADER FORENSICS — RECEIVED CHAIN
# ═══════════════════════════════════════════════════════════════

_IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_IPV6_RE = re.compile(r"\[?(?:IPv6:)?((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?::\d+\.\d+\.\d+\.\d+)?)\]?")

def _ips_in(s: str) -> List[str]:
    out: List[str] = []
    for m in _IPV4_RE.findall(s):
        if m not in out:
            out.append(m)
    for m in _IPV6_RE.findall(s):
        if is_ip(m) and m not in out and ":" in m:
            out.append(m)
    return out

def parse_received(value: str) -> Dict[str, Any]:
    """Parse a single Received: header into its clauses."""
    v = re.sub(r"\s+", " ", value or "").strip()
    hop: Dict[str, Any] = {"raw": v, "from": "", "from_ip": "", "by": "", "with": "",
                           "id": "", "for": "", "date": None, "date_raw": "", "ips": []}
    body, _, date_part = v.rpartition(";")
    if not body:
        body, date_part = v, ""
    hop["date_raw"] = date_part.strip()
    if date_part.strip():
        try:
            dt = parsedate_to_datetime(date_part.strip())
            if dt is not None and dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            hop["date"] = dt
        except (TypeError, ValueError, IndexError):
            hop["date"] = None
    m = re.search(r"\bfrom\s+(.+?)(?=\s+by\s|\s+with\s|\s+id\s|\s+for\s|$)", body, re.I)
    if m:
        hop["from"] = m.group(1).strip()
        ips = _ips_in(m.group(1))
        # prefer the bracketed / parenthesised connecting IP
        br = re.search(r"\[((?:IPv6:)?[0-9a-fA-F:.]+)\]", m.group(1))
        if br and is_ip(br.group(1).replace("IPv6:", "")):
            hop["from_ip"] = br.group(1).replace("IPv6:", "")
        elif ips:
            hop["from_ip"] = ips[-1]
    for key in ("by", "with", "id", "for"):
        m = re.search(rf"\b{key}\s+(\S+)", body, re.I)
        if m:
            hop[key] = m.group(1).strip("<>;")
    hop["ips"] = _ips_in(body)
    return hop

def received_chain(parsed: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return hops ordered origin → destination (headers are prepended, so reverse)."""
    hops = [parse_received(v) for v in hall(parsed, "Received", raw=True)]
    hops.reverse()
    prev = None
    for i, h in enumerate(hops):
        h["index"] = i + 1
        h["delay"] = None
        if prev is not None and prev.get("date") and h.get("date"):
            try:
                h["delay"] = (h["date"] - prev["date"]).total_seconds()
            except (TypeError, OverflowError):
                h["delay"] = None
        prev = h
    return hops

def originating_ip(hops: List[Dict[str, Any]], parsed: Dict[str, Any]) -> Tuple[str, str]:
    """Best guess of the sender's originating public IP + where it came from."""
    for name in ("X-Originating-IP", "X-Sender-IP", "X-Source-IP", "X-Real-IP"):
        v = hget(parsed, name)
        ips = _ips_in(v)
        if ips and ip_kind(ips[0]) == "public":
            return ips[0], name
    for h in hops:
        ip = h.get("from_ip", "")
        if ip and ip_kind(ip) == "public":
            return ip, f"Received hop {h['index']}"
    for h in hops:
        if h.get("from_ip"):
            return h["from_ip"], f"Received hop {h['index']} (non-public)"
    return "", ""

def _fmt_delay(sec: Optional[float]) -> str:
    if sec is None:
        return "-"
    neg = sec < 0
    s = abs(int(sec))
    if s < 60:
        t = f"{s}s"
    elif s < 3600:
        t = f"{s // 60}m{s % 60:02d}s"
    elif s < 86400:
        t = f"{s // 3600}h{(s % 3600) // 60:02d}m"
    else:
        t = f"{s // 86400}d{(s % 86400) // 3600}h"
    return ("-" if neg else "+") + t

def analyze_received(parsed: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    hops = received_chain(parsed)
    oip, osrc = originating_ip(hops, parsed)
    data = {"hops": hops, "originating_ip": oip, "originating_source": osrc,
            "originating_kind": ip_kind(oip) if oip else ""}
    if not hops:
        sig.append(signal("headers", "RCV-NONE", 8, "medium", "No Received headers",
                          "A message that travelled over SMTP always carries at least one Received "
                          "header. Its absence suggests a crafted / hand-edited message."))
        return sig, data
    if len(hops) == 1:
        sig.append(signal("headers", "RCV-ONE", 2, "low", "Single-hop delivery",
                          "Only one Received header — direct-to-MX delivery, common for bulk "
                          "senders and spam bots."))
    elif len(hops) > 15:
        sig.append(signal("headers", "RCV-LONG", 4, "low", f"Unusually long relay chain ({len(hops)} hops)",
                          "Excessive hops can indicate relaying through compromised hosts or loops."))
    undated = [h["index"] for h in hops if not h.get("date")]
    if undated:
        sig.append(signal("headers", "RCV-NODATE", 3, "low", "Received hop(s) without a parseable date",
                          "Legitimate MTAs always timestamp. Hops: " + ", ".join(map(str, undated))))
    lim = float(CONFIG.get("hop_delay_minutes", 60)) * 60
    neg = [h for h in hops if h.get("delay") is not None and h["delay"] < -300]
    slow = [h for h in hops if h.get("delay") is not None and h["delay"] > lim]
    if neg:
        sig.append(signal("headers", "RCV-TIMETRAVEL", 8, "medium", "Received chain goes back in time",
                          "A later hop is timestamped >5 min before an earlier one. Either a skewed "
                          "clock or forged Received headers were inserted.",
                          "; ".join(f"hop {h['index']} {_fmt_delay(h['delay'])}" for h in neg)))
    if slow:
        sig.append(signal("headers", "RCV-SLOW", 2, "low", "Long delay between relay hops",
                          "Queued mail; occasionally seen with spam relays.",
                          "; ".join(f"hop {h['index']} {_fmt_delay(h['delay'])}" for h in slow)))
    if oip:
        kind = ip_kind(oip)
        sig.append(signal("headers", "RCV-ORIGIN", 0, "info", f"Originating IP {oip} ({kind})",
                          f"Determined from {osrc}."))
    # helo name vs reverse name mismatch on first public hop
    for h in hops:
        f = h.get("from", "")
        m = re.match(r"(\S+)\s*\(([^)]*)\)", f)
        if m and h.get("from_ip") and ip_kind(h["from_ip"]) == "public":
            helo = m.group(1).lower()
            rdns = m.group(2).lower()
            if is_ip(helo.strip("[]")) :
                sig.append(signal("headers", "RCV-HELO-IP", 3, "low",
                                  "Sending host HELO'd with a bare IP literal",
                                  "Well-configured mail servers announce a FQDN.", f))
            elif "unknown" in rdns or "may be forged" in rdns:
                sig.append(signal("headers", "RCV-RDNS", 5, "medium",
                                  "Sending IP has no / forged reverse DNS (per receiving MTA)",
                                  "The receiving server annotated the hop as unknown or forged.", f))
            break
    return sig, data

# ═══════════════════════════════════════════════════════════════
# HEADER FORENSICS — IDENTITY HEADERS
# ═══════════════════════════════════════════════════════════════

def _addr(v: str) -> Tuple[str, str]:
    """Name and address. The name is decoded after both were told apart: an
    encoded name may hold a comma or an address of its own."""
    v = re.sub(r"\s*[\r\n]+\s*", " ", v or "")
    m = re.fullmatch(r"\s*(.*?)\s*<([^<>]*)>\s*(?:\([^()]*\))?\s*", v, re.S)
    name, a = m.groups() if m and "," not in m.group(2) else parseaddr(v)
    return decode_hdr(re.sub(r'\\\\(.)', r"\\1", name.strip().strip('"'))).strip().strip('"'), a.strip().lower()

def identity(parsed: Dict[str, Any]) -> Dict[str, Any]:
    def raw(name: str) -> str:
        return next(iter(hall(parsed, name, raw=True)), "")
    fn, fa = _addr(raw("From"))
    _, ra = _addr(raw("Reply-To"))
    _, rp = _addr(raw("Return-Path"))
    _, sa = _addr(raw("Sender"))
    tos = [a for _, a in getaddresses(hall(parsed, "To", raw=True) + hall(parsed, "Cc", raw=True)) if a]
    return {
        "from_name": fn, "from_addr": fa, "from_domain": domain_of_addr(fa),
        "reply_to": ra, "reply_domain": domain_of_addr(ra),
        "return_path": rp, "return_domain": domain_of_addr(rp),
        "sender": sa, "sender_domain": domain_of_addr(sa),
        "to": tos, "subject": hget(parsed, "Subject"),
        "date": hget(parsed, "Date"), "message_id": hget(parsed, "Message-ID"),
        "from_count": len(hall(parsed, "From")),
        "x_mailer": hget(parsed, "X-Mailer") or hget(parsed, "User-Agent"),
    }

_MAILER_KIT = re.compile(r"king\s*phisher|gophish|leaf\s*phpmailer|sendblaster|atomic\s*mail", re.I)
_MAILER_SCRIPT = re.compile(r"phpmailer|swiftmailer|mass\s*mail|bulk\s*mail|\bphp/\d|\bpython|smtplib|mailkit", re.I)

def analyze_identity(parsed: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    idn = identity(parsed)
    fd, fa = idn["from_domain"], idn["from_addr"]
    if not fa:
        sig.append(signal("headers", "FROM-MISSING", 15, "high", "From header missing or unparseable",
                          "Every RFC 5322 message requires a From address.", hget(parsed, "From")))
    elif not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s.]{2,}$", fa):
        sig.append(signal("headers", "FROM-MALFORMED", 8, "medium", "Malformed From address",
                          "The From address does not look like a valid mailbox.", fa))
    if idn["from_count"] > 1:
        sig.append(signal("headers", "FROM-MULTI", 15, "high", "Multiple From headers",
                          "Duplicate From headers are a known trick to make the client display a "
                          "different sender than the one DMARC evaluates."))
    name_part = idn["from_name"]
    if "@" in name_part and fa:
        m = re.search(r"[\w.+-]+@([\w-]+\.)+[\w-]+", name_part or "")
        if m and m.group(0).lower() != fa and not same_org(domain_of_addr(m.group(0)), fd):
            sig.append(signal("headers", "FROM-NAME-ADDR", 18, "high",
                              "Display name contains a different email address",
                              "The display name shows one address while mail actually comes from "
                              "another — classic display-name spoofing.",
                              f"name='{name_part}' actual=<{fa}>"))
    rp = idn["return_domain"]
    if rp and fd and not same_org(rp, fd):
        sig.append(signal("headers", "RP-MISMATCH", 6, "medium", "Return-Path domain ≠ From domain",
                          "The envelope sender (bounce address) belongs to a different organisation. "
                          "Normal for ESPs (SendGrid, Mailchimp…), but a common trait of spoofing.",
                          f"Return-Path={rp}  From={fd}"))
    elif rp and fd:
        sig.append(signal("headers", "RP-ALIGNED", -2, "good", "Return-Path aligned with From", "",
                          f"{rp} ~ {fd}"))
    if not idn["return_path"] and hall(parsed, "Received"):
        sig.append(signal("headers", "RP-MISSING", 2, "low", "No Return-Path header",
                          "Usually added by the final MTA; missing on some exports."))
    rd = idn["reply_domain"]
    if rd and fd and not same_org(rd, fd):
        w = 12 if rd in FREEMAIL else 9
        sig.append(signal("headers", "REPLYTO-MISMATCH", w, "high" if w >= 12 else "medium",
                          "Reply-To points to a different domain than From",
                          "Replies are silently diverted elsewhere — a hallmark of BEC and "
                          "credential/payment fraud" + (" (freemail Reply-To)." if rd in FREEMAIL else "."),
                          f"Reply-To={idn['reply_to']}  From={fa}"))
    sd = idn["sender_domain"]
    if sd and fd and not same_org(sd, fd):
        sig.append(signal("headers", "SENDER-MISMATCH", 3, "low", "Sender header differs from From",
                          "Sent 'on behalf of' another domain.", f"Sender={idn['sender']}"))
    # Message-ID
    mid = idn["message_id"].strip()
    if not mid:
        sig.append(signal("headers", "MSGID-MISSING", 6, "medium", "Message-ID missing",
                          "Virtually every legitimate MUA/MTA generates a Message-ID."))
    else:
        m = re.match(r"^<([^<>@\s]+)@([^<>@\s]+)>$", mid)
        if not m:
            sig.append(signal("headers", "MSGID-MALFORMED", 5, "medium", "Malformed Message-ID",
                              "Expected the form <unique@domain>.", mid))
        else:
            mdom = m.group(2).lower()
            if fd and not same_org(mdom, fd) and not is_ip(mdom.strip("[]")):
                sig.append(signal("headers", "MSGID-DOMAIN", 2, "low",
                                  "Message-ID domain differs from From domain",
                                  "Common with ESPs and cloud mail, but notable alongside other signals.",
                                  f"{mid}"))
            if re.search(r"localhost|localdomain|\.local$", mdom):
                sig.append(signal("headers", "MSGID-LOCAL", 4, "low",
                                  "Message-ID generated on a local/unnamed host",
                                  "Typical of scripts and mass-mailers run from workstations.", mid))
    # Date
    sig.extend(_analyze_date(idn["date"], received_chain(parsed)))
    # Mailer
    xm = idn["x_mailer"]
    if xm and _MAILER_KIT.search(xm):
        sig.append(signal("headers", "MAILER", 12, "high", "Sent by a phishing or mass-mailing kit",
                          "The X-Mailer / User-Agent header names it.", xm))
    elif xm and _MAILER_SCRIPT.search(xm):
        sig.append(signal("headers", "MAILER", 3, "low", "Sent by a script, not by a mail program",
                          "Phishing pages do that, and so does every ordinary website.", xm))
    if not idn["subject"].strip():
        sig.append(signal("headers", "SUBJ-EMPTY", 2, "low", "Empty subject", ""))
    if not idn["to"]:
        sig.append(signal("headers", "TO-EMPTY", 4, "low", "No visible To/Cc recipients",
                          "Recipients hidden in Bcc — typical of mass mailings."))
    elif len(idn["to"]) > 25:
        sig.append(signal("headers", "TO-MANY", 3, "low", f"Large recipient list ({len(idn['to'])})", ""))
    for d in parsed.get("defects", []):
        if d in ("StartBoundaryNotFoundDefect", "MultipartInvariantViolationDefect",
                 "InvalidHeaderDefect", "MissingHeaderBodySeparatorDefect"):
            sig.append(signal("headers", "MIME-DEFECT", 3, "low", f"MIME structure defect: {d}",
                              "Malformed MIME is used to confuse filters and parsers."))
            break
    return sig, idn

def _analyze_date(date_hdr: str, hops: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    if not date_hdr.strip():
        sig.append(signal("headers", "DATE-MISSING", 5, "medium", "Date header missing",
                          "Required by RFC 5322; absent in many crafted messages."))
        return sig
    try:
        dt = parsedate_to_datetime(date_hdr)
    except (TypeError, ValueError, IndexError):
        dt = None
    if dt is None:
        sig.append(signal("headers", "DATE-BAD", 5, "medium", "Unparseable Date header", "", date_hdr))
        return sig
    if dt.tzinfo is None:
        if not re.search(r"-0000\s*(\(.*\))?\s*$", date_hdr):      # UTC, the sender's own zone is not told
            sig.append(signal("headers", "DATE-NOTZ", 2, "low", "Date header without timezone", "", date_hdr))
        dt = dt.replace(tzinfo=timezone.utc)
    m = re.search(r"([+-])(\d{2})(\d{2})\s*(\(.*\))?\s*$", date_hdr.strip())
    if m:
        if int(m.group(2)) > 14 or int(m.group(3)) not in (0, 30, 45):
            sig.append(signal("headers", "DATE-TZ", 4, "low", "Impossible timezone offset in Date",
                              "Real-world offsets range −12:00…+14:00 in 15/30-minute steps.", date_hdr))
    ref = None
    dated = [h["date"] for h in hops if h.get("date")]
    if dated:
        ref = dated[-1]  # final delivery hop
    now = datetime.now(timezone.utc)
    anchor = ref or now
    fut = float(CONFIG.get("future_minutes", 15)) * 60
    try:
        diff = (dt - anchor).total_seconds()
    except (TypeError, OverflowError):
        return sig
    if diff > fut:
        sig.append(signal("headers", "DATE-FUTURE", 6, "medium", "Date header is in the future",
                          f"Date is {_fmt_delay(diff)} relative to "
                          + ("final delivery." if ref else "now."), date_hdr))
    stale = float(CONFIG.get("stale_days", 30)) * 86400
    if ref and -diff > stale:
        sig.append(signal("headers", "DATE-STALE", 5, "medium",
                          "Date header far older than delivery time",
                          f"Written {_fmt_delay(-diff)} before it was delivered — "
                          "back-dated or replayed message.", date_hdr))
    return sig
