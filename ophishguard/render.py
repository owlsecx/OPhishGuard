

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path
from .config import CONFIG
from .domains import ip_kind
from .headers import _fmt_delay
from .scoring import verdict_color
from .signals import CATEGORIES, _clip, sev_label
from .ui import C, color, err, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 30) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score < int(CONFIG.get("suspicious_at", 25)) else \
        C.ORANGE if score < int(CONFIG.get("phish_at", 55)) else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_verdict(rep: Dict[str, Any]) -> None:
    section("Verdict")
    v = rep.get("verdict", "?")
    print(f"  │ Score    : {score_bar(rep.get('score', 0))} "
          + color(f"{rep.get('score', 0):>3}/100", verdict_color(v)))
    print(f"  │ Verdict  : " + color(v.upper(), verdict_color(v)))
    pc = rep.get("per_category", {})
    for cat, (name, cap) in CATEGORIES.items():
        val = pc.get(cat, 0)
        if val or rep.get("headers_only") is False:
            bar = color("■" * max(0, val // 2), C.RED if val >= 15 else C.ORANGE if val >= 6 else C.YELLOW)
            print(f"  │   {name:<22} {val:>3}/{cap:<3} {bar}")
    if rep.get("credit"):
        print(f"  │   {'Trust credit':<22} {rep['credit']:>3}      " + color("(auth pass / alignment)", C.GREEN))

def render_summary(rep: Dict[str, Any]) -> None:
    idn = rep.get("identity", {})
    section("Message")
    print(f"  │ File        : {color(rep.get('source', ''), C.CYAN)}")
    print(f"  │ SHA-256     : {color(rep.get('sha256', ''), C.DIM)}")
    print(f"  │ Subject     : {color(_clip(idn.get('subject', ''), 90), C.WHITE)}")
    fr = f"\"{idn.get('from_name', '')}\" <{idn.get('from_addr', '')}>" if idn.get("from_name") else idn.get("from_addr", "")
    print(f"  │ From        : {color(fr, C.WHITE)}")
    for lbl, k in (("Reply-To", "reply_to"), ("Return-Path", "return_path"), ("Sender", "sender")):
        if idn.get(k):
            print(f"  │ {lbl:<11} : {idn[k]}")
    if idn.get("to"):
        print(f"  │ To/Cc       : {_clip(', '.join(idn['to']), 90)}")
    print(f"  │ Date        : {idn.get('date', '')}")
    print(f"  │ Message-ID  : {_clip(idn.get('message_id', ''), 90)}")
    if idn.get("x_mailer"):
        print(f"  │ Mailer      : {_clip(idn['x_mailer'], 90)}")

def render_received(rep: Dict[str, Any]) -> None:
    rc = rep.get("received", {})
    hops = rc.get("hops", [])
    section(f"Received chain ({len(hops)} hops, origin → recipient)")
    if not hops:
        warn("No Received headers.")
        return
    rows = []
    for h in hops:
        ip = h.get("from_ip", "")
        kind = ip_kind(ip) if ip else ""
        ipc = color(ip, C.GREEN if kind == "public" else C.DIM) if ip else "-"
        d = h.get("date")
        rows.append([str(h["index"]), _clip(h.get("from", "") or "-", 34), ipc,
                     _clip(h.get("by", "") or "-", 28),
                     d.strftime("%Y-%m-%d %H:%M:%S %z") if d else color("?", C.ORANGE),
                     _fmt_delay(h.get("delay"))])
    table(["#", "From", "IP", "By", "Timestamp", "Δ"], rows, max_col=36)
    if rc.get("originating_ip"):
        print()
        ok(f"Originating IP: {color(rc['originating_ip'], C.CYAN)} "
           + color(f"({rc.get('originating_kind', '')}, via {rc.get('originating_source', '')})", C.DIM))

def _res_c(r: str) -> str:
    c = C.GREEN if r == "pass" else C.RED if r in ("fail", "softfail", "permerror") else C.ORANGE
    return color(r, c)

def render_auth(rep: Dict[str, Any]) -> None:
    a = rep.get("auth", {})
    section("Authentication")
    if not a:
        warn("Authentication analysis unavailable.")
        return
    print(f"  │ SPF   : {_res_c(a.get('spf', 'none')):<20}  domain={a.get('spf_domain') or '-'}  "
          f"aligned={'yes' if a.get('spf_aligned') else 'no'}")
    print(f"  │ DKIM  : {_res_c(a.get('dkim', 'none')):<20}  d={', '.join(a.get('dkim_domains', [])) or '-'}  "
          f"aligned={'yes' if a.get('dkim_aligned') else 'no'}")
    print(f"  │ DMARC : {_res_c(a.get('dmarc', 'none'))}")
    print(f"  │ ARC   : {a.get('arc', 'none')}  (seals: {a.get('arc_count', 0)})")
    if a.get("compauth"):
        print(f"  │ compauth : {_res_c(a['compauth'])}")
    for d in a.get("dkim_signatures", [])[:4]:
        print(color(f"  │   DKIM-Signature d={d['d']} s={d['s']} a={d['a']}"
                    + (f" l={d['l']}" if d['l'] else ""), C.DIM))

def render_urls(rep: Dict[str, Any], limit: int = 40) -> None:
    u = rep.get("urls", {})
    urls = u.get("urls", [])
    section(f"URLs ({len(urls)} found, {len(u.get('hosts', []))} hosts) — not fetched")
    if not urls:
        info("No URLs in message body.")
        return
    for x in sorted(urls, key=lambda r: -r.get("risk", 0))[:limit]:
        r = x.get("risk", 0)
        c = C.RED if r >= 15 else C.ORANGE if r >= 6 else C.GREEN if r == 0 else C.YELLOW
        print(f"  │ {color(f'[{r:>3}]', c)} {_clip(x['url'], 90)}")
        if x.get("text") and x.get("source") == "a[href]":
            print(color(f"  │        text: {_clip(x['text'], 80)}", C.DIM))
        for f, w, note in x.get("flags", []):
            if w > 0:
                print(color(f"  │        • {f}: {note}", C.ORANGE if w >= 6 else C.DIM))
    if len(urls) > limit:
        info(f"… {len(urls) - limit} more (export JSON for the full list)")

def render_attachments(rep: Dict[str, Any]) -> None:
    at = rep.get("attachments", {}).get("attachments", [])
    section(f"Attachments ({len(at)}) — metadata only, never opened")
    if not at:
        info("No attachments.")
        return
    for a in at:
        r = a.get("risk", 0)
        c = C.RED if r >= 15 else C.ORANGE if r >= 6 else C.GREEN
        print(f"  │ {color(f'[{r:>3}]', c)} {color(a['filename'], C.WHITE)}  "
              + color(f"{a['content_type']}  {a['size']:,} B  magic={a.get('magic', '')}", C.DIM))
        print(color(f"  │        sha256 {a['sha256']}", C.DIM))
        for f, w, note in a.get("flags", []):
            print(color(f"  │        • {note}", C.ORANGE if w >= 6 else C.DIM))

def render_signals(rep: Dict[str, Any], categories: Optional[List[str]] = None) -> None:
    sigs = [s for s in rep.get("signals", []) if not categories or s["category"] in categories]
    if not CONFIG.get("show_benign_signals", True):
        sigs = [s for s in sigs if s["weight"] > 0]
    section(f"Signals ({len(sigs)})")
    if not sigs:
        ok("No signals raised.")
        return
    for s in sigs:
        w = s["weight"]
        ws = color(f"{w:+d}".rjust(4), C.GREEN if w < 0 else C.RED if w >= 12 else C.ORANGE if w >= 5 else C.DIM)
        print(f"  {sev_label(s['severity'])} {ws}  {color(s['title'], C.WHITE)} "
              + color(f"[{s['id']}]", C.DIM))
        if s.get("detail"):
            wrap_print(s["detail"], indent=18)
        if s.get("evidence"):
            wrap_print("↳ " + s["evidence"], indent=18, clr=C.CYAN)

def render_report(rep: Dict[str, Any], full: bool = True) -> None:
    if rep.get("error"):
        err(f"{rep.get('source', '')}: {rep['error']}")
        return
    print_header(f"OPhishGuard Report — {Path(rep.get('source', '')).name}")
    render_summary(rep)
    render_verdict(rep)
    if full:
        render_received(rep)
        render_auth(rep)
        if not rep.get("headers_only"):
            render_urls(rep)
            render_attachments(rep)
    render_signals(rep)
    for e in rep.get("errors", []):
        warn(f"Analyzer error (skipped): {e}")
