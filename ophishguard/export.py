

from __future__ import annotations
from .deps import Any, Dict, List, Path, csv, datetime, io, json, re, textwrap
from .constants import __author__, __version__, __website__
from .headers import _fmt_delay
from .save import offer_clipboard, offer_save
from .signals import _clip
from .ui import C, ask, color, confirm, stamp

# ═══════════════════════════════════════════════════════════════
# EXPORT — TXT / MD / JSON / CSV
# ═══════════════════════════════════════════════════════════════

def report_to_txt(reports: List[Dict[str, Any]]) -> str:
    out = io.StringIO()
    w = out.write
    w(f"OPhishGuard {__version__} — Phishing Email Analysis\n")
    w(f"Generated: {stamp()}   Author: {__author__}   {__website__}\n")
    w("=" * 72 + "\n")
    for rep in reports:
        w(f"\nFile    : {rep.get('source', '')}\n")
        if rep.get("error"):
            w(f"ERROR   : {rep['error']}\n")
            continue
        idn = rep.get("identity", {})
        w(f"SHA-256 : {rep.get('sha256', '')}\n")
        w(f"Subject : {idn.get('subject', '')}\n")
        w(f"From    : {idn.get('from_name', '')} <{idn.get('from_addr', '')}>\n")
        if idn.get("reply_to"):
            w(f"Reply-To: {idn['reply_to']}\n")
        if idn.get("return_path"):
            w(f"Ret-Path: {idn['return_path']}\n")
        w(f"Date    : {idn.get('date', '')}\n")
        w(f"SCORE   : {rep.get('score', 0)}/100   VERDICT: {rep.get('verdict', '').upper()}\n")
        a = rep.get("auth", {})
        if a:
            w(f"Auth    : SPF={a.get('spf')} DKIM={a.get('dkim')} DMARC={a.get('dmarc')} ARC={a.get('arc')}\n")
        rc = rep.get("received", {})
        if rc.get("originating_ip"):
            w(f"Origin  : {rc['originating_ip']} ({rc.get('originating_source', '')})\n")
        hops = rc.get("hops", [])
        if hops:
            w(f"\n  Received chain ({len(hops)}):\n")
            for h in hops:
                d = h.get("date")
                w(f"   {h['index']:>2}. from {_clip(h.get('from', '') or '-', 40)} [{h.get('from_ip', '')}] "
                  f"by {_clip(h.get('by', '') or '-', 30)} {d.isoformat() if d else '?'} {_fmt_delay(h.get('delay'))}\n")
        urls = rep.get("urls", {}).get("urls", [])
        if urls:
            w(f"\n  URLs ({len(urls)}):\n")
            for u in sorted(urls, key=lambda r: -r.get("risk", 0)):
                fl = ",".join(f for f, wt, _ in u.get("flags", []) if wt > 0)
                w(f"   [{u.get('risk', 0):>3}] {u['url']}" + (f"  ({fl})" if fl else "") + "\n")
        atts = rep.get("attachments", {}).get("attachments", [])
        if atts:
            w(f"\n  Attachments ({len(atts)}):\n")
            for at in atts:
                w(f"   [{at.get('risk', 0):>3}] {at['filename']} {at['content_type']} {at['size']}B "
                  f"sha256={at['sha256']}\n")
        w(f"\n  Signals ({len(rep.get('signals', []))}):\n")
        for s in rep.get("signals", []):
            w(f"   {s['weight']:+4d} {s['severity'].upper():<8} {s['title']} [{s['id']}]\n")
            if s.get("detail"):
                w(textwrap.indent(textwrap.fill(s["detail"], 64), " " * 17) + "\n")
            if s.get("evidence"):
                w(" " * 17 + "evidence: " + s["evidence"] + "\n")
        w("-" * 72 + "\n")
    return out.getvalue()

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(reports: List[Dict[str, Any]]) -> str:
    L: List[str] = [f"# OPhishGuard Report", "",
                    f"*Generated {stamp()} by OPhishGuard {__version__} — {__website__}*", ""]
    if len(reports) > 1:
        L += ["## Summary", "", "| File | Score | Verdict | From | Subject |", "|---|---:|---|---|---|"]
        for r in reports:
            idn = r.get("identity", {})
            L.append(f"| {_md_esc(Path(r.get('source', '')).name)} | {r.get('score', 0)} | "
                     f"{r.get('verdict', '')} | {_md_esc(idn.get('from_addr', ''))} | "
                     f"{_md_esc(_clip(idn.get('subject', ''), 60))} |")
        L.append("")
    for r in reports:
        L.append(f"## {_md_esc(Path(r.get('source', '')).name)}")
        L.append("")
        if r.get("error"):
            L += [f"**Error:** {r['error']}", ""]
            continue
        idn = r.get("identity", {})
        a = r.get("auth", {})
        L += [f"- **Score:** {r.get('score', 0)}/100 — **{r.get('verdict', '').upper()}**",
              f"- **Subject:** {_md_esc(idn.get('subject', ''))}",
              f"- **From:** `{idn.get('from_name', '')} <{idn.get('from_addr', '')}>`",
              f"- **Reply-To:** `{idn.get('reply_to', '') or '-'}`  **Return-Path:** `{idn.get('return_path', '') or '-'}`",
              f"- **Auth:** SPF `{a.get('spf', '-')}` · DKIM `{a.get('dkim', '-')}` · DMARC `{a.get('dmarc', '-')}`",
              f"- **Originating IP:** `{r.get('received', {}).get('originating_ip', '') or '-'}`",
              f"- **SHA-256:** `{r.get('sha256', '')}`", ""]
        L += ["### Signals", "", "| Weight | Severity | Signal | Evidence |", "|---:|---|---|---|"]
        for s in r.get("signals", []):
            L.append(f"| {s['weight']:+d} | {s['severity']} | {_md_esc(s['title'])} | {_md_esc(_clip(s.get('evidence', ''), 80))} |")
        L.append("")
        urls = r.get("urls", {}).get("urls", [])
        if urls:
            L += ["### URLs (defanged)", "", "| Risk | URL | Flags |", "|---:|---|---|"]
            for u in sorted(urls, key=lambda x: -x.get("risk", 0))[:100]:
                fl = ", ".join(f for f, wt, _ in u.get("flags", []) if wt > 0)
                L.append(f"| {u.get('risk', 0)} | `{defang(u['url'])}` | {fl} |")
            L.append("")
        atts = r.get("attachments", {}).get("attachments", [])
        if atts:
            L += ["### Attachments", "", "| Risk | Name | Type | Size | SHA-256 |", "|---:|---|---|---:|---|"]
            for at in atts:
                L.append(f"| {at.get('risk', 0)} | {_md_esc(at['filename'])} | {at['content_type']} | "
                         f"{at['size']} | `{at['sha256']}` |")
            L.append("")
    return "\n".join(L) + "\n"

def defang(url: str) -> str:
    u = re.sub(r"^http", "hxxp", url, flags=re.I)
    return u.replace(".", "[.]", 3) if "://" in u else u.replace(".", "[.]")

def _jsonable(rep: Dict[str, Any]) -> Dict[str, Any]:
    def conv(o: Any) -> Any:
        if isinstance(o, datetime):
            return o.isoformat()
        if isinstance(o, dict):
            return {k: conv(v) for k, v in o.items() if k != "msg"}
        if isinstance(o, (list, tuple)):
            return [conv(x) for x in o]
        return o
    return conv(rep)

def report_to_json(reports: List[Dict[str, Any]]) -> str:
    payload = {"tool": "OPhishGuard", "version": __version__, "author": __author__,
               "website": __website__, "generated": stamp(utc=True) + "Z",
               "reports": [_jsonable(r) for r in reports]}
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)

def report_to_csv(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["file", "score", "verdict", "from", "subject", "spf", "dkim", "dmarc",
                 "category", "signal_id", "weight", "severity", "title", "evidence"])
    for r in reports:
        idn = r.get("identity", {})
        a = r.get("auth", {}) or {}
        base = [r.get("source", ""), r.get("score", 0), r.get("verdict", ""), idn.get("from_addr", ""),
                idn.get("subject", ""), a.get("spf", ""), a.get("dkim", ""), a.get("dmarc", "")]
        if r.get("error"):
            wr.writerow(base + ["", "ERROR", "", "", r["error"], ""])
            continue
        sigs = r.get("signals", [])
        if not sigs:
            wr.writerow(base + ["", "", "", "", "", ""])
        for s in sigs:
            wr.writerow(base + [s["category"], s["id"], s["weight"], s["severity"], s["title"], s.get("evidence", "")])
    return buf.getvalue()

def urls_to_csv(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["file", "url", "host", "source", "link_text", "risk", "flags"])
    for r in reports:
        for u in r.get("urls", {}).get("urls", []):
            wr.writerow([r.get("source", ""), u["url"], u.get("host", ""), u.get("source", ""),
                         u.get("text", ""), u.get("risk", 0),
                         ";".join(f for f, w, _ in u.get("flags", []) if w > 0)])
    return buf.getvalue()

_FORMATS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
            "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv")}

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).stem or "report")[:60]

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser → clipboard."""
    if not reports:
        return
    print()
    if not confirm("Export report?"):
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    fmt = ask("Format", "1")
    key = {"1": "txt", "2": "md", "3": "json", "4": "csv"}.get(fmt, "txt")
    fn, ext = _FORMATS[key]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"ophishguard-{label or _safe_name(reports[0].get('source', 'report'))}-{ts}"
    data = fn(reports)
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)
