

from __future__ import annotations
from .signals import plain
from .deps import Any, Dict, List
from .attachments import analyze_attachments
from .auth import analyze_auth
from .config import CONFIG
from .constants import __version__
from .content import analyze_content
from .headers import analyze_identity, analyze_received, identity
from .parser import ParseError, parse_message_bytes, read_messages
from .reputation import analyze_sender
from .signals import CATEGORIES, _SEV_RANK
from .ui import C, stamp
from .urls import analyze_urls

# ═══════════════════════════════════════════════════════════════
# SCORING & VERDICT
# ═══════════════════════════════════════════════════════════════

VERDICTS = ("benign", "suspicious", "likely-phish")

def compute_score(signals: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Sum weights per category (capped), add trust credit, clamp 0–100."""
    per: Dict[str, int] = {}
    credit = 0
    for s in signals:
        w = s["weight"]
        if w < 0:
            credit += w
        else:
            per[s["category"]] = per.get(s["category"], 0) + w
    capped = {c: min(v, CATEGORIES.get(c, ("", 30))[1]) for c, v in per.items()}
    raw = sum(capped.values())
    # trust credit can only offset part of the risk — strong red flags survive a DMARC pass
    crit = sum(1 for s in signals if s["severity"] == "critical")
    credit_cap = 8 if crit else 20
    total = raw + max(credit, -credit_cap)
    # synergy: impersonation + action vector is the core phishing pattern
    cats_hit = {c for c, v in capped.items() if v >= 10}
    if {"sender", "urls"} <= cats_hit or {"sender", "attachments"} <= cats_hit:
        total += 8
    if "auth" in cats_hit and ("sender" in cats_hit or "content" in cats_hit):
        total += 5
    total = int(max(0, min(100, round(total))))
    sus = int(CONFIG.get("suspicious_at", 25))
    ph = int(CONFIG.get("phish_at", 55))
    verdict = "likely-phish" if total >= ph else "suspicious" if total >= sus else "benign"
    if crit >= 2 and verdict == "benign":
        verdict = "suspicious"
    return {"score": total, "verdict": verdict, "per_category": capped, "raw": raw,
            "credit": credit, "critical": crit}

def verdict_color(v: str) -> str:
    return {"benign": C.GREEN, "suspicious": C.ORANGE, "likely-phish": C.RED + C.BOLD}.get(v, C.WHITE)

def analyze(parsed: Dict[str, Any], headers_only: bool = False) -> Dict[str, Any]:
    """Run every analyzer and build a report. Each analyzer is isolated: one failing never kills the run."""
    signals: List[Dict[str, Any]] = []
    errors: List[str] = []
    rep: Dict[str, Any] = {"source": parsed.get("source", ""), "size": parsed.get("size", 0),
                           "sha256": parsed.get("sha256", ""), "analyzed": stamp(),
                           "tool": f"OPhishGuard {__version__}", "headers_only": headers_only}

    def run(name: str, fn, *a):
        try:
            return fn(*a)
        except Exception as e:  # defensive: report, never crash
            errors.append(f"{name}: {type(e).__name__}: {e}")
            return None

    r = run("identity", analyze_identity, parsed)
    idn = r[1] if r else identity_safe(parsed)
    if r:
        signals += r[0]
    rep["identity"] = idn
    r = run("received", analyze_received, parsed)
    if r:
        signals += r[0]
        rep["received"] = r[1]
    else:
        rep["received"] = {"hops": [], "originating_ip": ""}
    r = run("auth", analyze_auth, parsed, idn)
    if r:
        signals += r[0]
        rep["auth"] = r[1]
    else:
        rep["auth"] = {}
    r = run("sender", analyze_sender, parsed, idn)
    if r:
        signals += r[0]
        rep["sender"] = r[1]
    hp = None
    if not headers_only:
        r = run("urls", analyze_urls, parsed, idn)
        if r:
            signals += r[0]
            rep["urls"] = r[1]
            hp = r[2]
        else:
            rep["urls"] = {"count": 0, "urls": [], "hosts": []}
        r = run("content", analyze_content, parsed, idn, hp)
        if r:
            signals += r[0]
            rep["content"] = r[1]
        r = run("attachments", analyze_attachments, parsed)
        if r:
            signals += r[0]
            rep["attachments"] = r[1]
        else:
            rep["attachments"] = {"count": 0, "attachments": []}
    signals.sort(key=lambda s: (-s["weight"], _SEV_RANK.get(s["severity"], 9)))
    rep["signals"] = signals
    rep["errors"] = errors
    rep["notes"] = parsed.get("notes", []) + (rep.get("urls") or {}).get("notes", []) + [f"a check failed and is missing in the score: {e}" for e in errors]
    if headers_only:
        rep["notes"].insert(0, "only the headers were judged, not text, links and attachments")
    rep.update(compute_score(signals))
    rep["parts"] = parsed.get("parts", [])
    rep["defects"] = parsed.get("defects", [])
    rep["headers"] = parsed.get("headers", [])
    return plain(rep)

def identity_safe(parsed: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return identity(parsed)
    except Exception:
        return {"from_name": "", "from_addr": "", "from_domain": "", "reply_to": "", "reply_domain": "",
                "return_path": "", "return_domain": "", "sender": "", "sender_domain": "", "to": [],
                "subject": "", "date": "", "message_id": "", "from_count": 0, "x_mailer": ""}

def error_report(source: str, message: str) -> Dict[str, Any]:
    return plain({"source": source, "error": message, "score": 0, "verdict": "error",
                  "signals": [], "identity": identity_safe({"headers": [], "raw_headers": []})})

def analyze_bytes(data: bytes, source: str, headers_only: bool = False) -> Dict[str, Any]:
    try:
        return analyze(parse_message_bytes(data, source), headers_only=headers_only)
    except ParseError as e:
        return error_report(source, str(e))

def analyze_file(path: str, headers_only: bool = False) -> List[Dict[str, Any]]:
    """One report for each message of the file, an error report for what cannot be read."""
    try:
        messages = read_messages(path)
    except ParseError as e:
        return [error_report(str(path), str(e))]
    return [analyze_bytes(data, name, headers_only) for name, data in messages]
