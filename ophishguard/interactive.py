

from __future__ import annotations
from .deps import Any, Dict, Optional, Path
from .batch import find_emls, render_batch_summary, run_batch
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __version__, __website__
from .domains import idna_decode, norm_domain, registrable
from .export import _safe_name, offer_export, urls_to_csv
from .html import html_to_text
from .parser import ParseError, parse_message_bytes, read_messages
from .render import render_attachments, render_auth, render_received, render_report, render_signals, render_summary, render_urls, render_verdict
from .reputation import lookalike_check, skeleton
from .save import offer_clipboard, offer_save
from .scoring import analyze
from .signals import CATEGORIES, _clip, sev_label
from .ui import C, ask, color, confirm, err, hint, info, ok, print_header, section, warn
from .urls import _host_from, analyze_url

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None, "parsed": None}

def _ask_eml() -> Optional[str]:
    last = _LAST.get("report")
    dflt = last.get("source", "") if last and Path(last.get("source", "")).is_file() else ""
    p = ask("Path to .eml file", dflt).strip("'\"")
    if not p:
        err("No file given.")
        return None
    pp = Path(p).expanduser()
    if not pp.is_file():
        err(f"Not a file: {pp}")
        return None
    return str(pp)

def _load(path: str, headers_only: bool = False) -> Optional[Dict[str, Any]]:
    info(f"Parsing {path} (attachments are hashed in memory, never opened)…")
    try:
        messages = read_messages(path)
        name, data = messages[0]
        if len(messages) > 1:
            n = ask(f"The file holds {len(messages)} messages. Which one", "1")
            if not n.isdigit() or not 1 <= int(n) <= len(messages):
                err("No such message. Use Batch Directory for all of them.")
                return None
            name, data = messages[int(n) - 1]
        parsed = parse_message_bytes(data, name)
    except ParseError as e:
        err(str(e))
        return None
    rep = analyze(parsed, headers_only=headers_only)
    _LAST["report"], _LAST["parsed"] = rep, parsed
    return rep

def module_full() -> None:
    print_header("Full Analysis")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p)
    if rep:
        render_report(rep)
        offer_export([rep])

def module_quick() -> None:
    print_header("Quick Verdict")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p)
    if not rep:
        return
    render_summary(rep)
    render_verdict(rep)
    section("Top reasons")
    for s in [x for x in rep["signals"] if x["weight"] > 0][:6]:
        print(f"  │ {sev_label(s['severity'])} {color(format(s['weight'], '+d'), C.ORANGE)} {s['title']}")

def module_headers() -> None:
    print_header("Header Forensics")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p, headers_only=True)
    if not rep:
        return
    render_summary(rep)
    render_received(rep)
    render_signals(rep, ["headers"])
    offer_export([rep], "headers")

def module_auth() -> None:
    print_header("Authentication (SPF / DKIM / DMARC / ARC)")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p, headers_only=True)
    if not rep:
        return
    render_auth(rep)
    a = rep.get("auth", {})
    for r in a.get("results", [])[:12]:
        print(color(f"  │   [{r['authserv'] or '?'}] {r['method']}={r['result']} "
                    + " ".join(f"{k}={v}" for k, v in r["props"].items()), C.DIM))
    render_signals(rep, ["auth"])

def module_sender() -> None:
    print_header("Sender Reputation & Lookalikes")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p, headers_only=True)
    if not rep:
        return
    render_summary(rep)
    s = rep.get("sender", {})
    section("Sender domain")
    print(f"  │ Domain     : {s.get('from_domain', '-')}")
    if s.get("from_unicode") and s.get("from_unicode") != s.get("from_domain"):
        print(f"  │ Unicode    : {color(s['from_unicode'], C.ORANGE)}")
    print(f"  │ Freemail   : {'yes' if s.get('freemail') else 'no'}")
    for h in s.get("lookalikes", []):
        print(f"  │ {color('Lookalike', C.RED)} : {h['legit']} via {h['technique']}")
    render_signals(rep, ["sender"])

def module_urls() -> None:
    print_header("URL Analysis (offline, no fetching)")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p)
    if not rep:
        return
    render_urls(rep, limit=200)
    render_signals(rep, ["urls"])
    if rep.get("urls", {}).get("urls") and confirm("Export URL list as CSV?"):
        offer_save(urls_to_csv([rep]), f"ophishguard-urls-{_safe_name(p)}.csv", ask_first=False)

def module_attachments() -> None:
    print_header("Attachment Triage (hash only, never opened)")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p)
    if not rep:
        return
    render_attachments(rep)
    render_signals(rep, ["attachments"])
    atts = rep.get("attachments", {}).get("attachments", [])
    if atts and confirm("Copy SHA-256 hashes to clipboard?"):
        offer_clipboard("\n".join(f"{a['sha256']}  {a['filename']}" for a in atts))

def module_content() -> None:
    print_header("Content Heuristics")
    p = _ask_eml()
    if not p:
        return
    rep = _load(p)
    if not rep:
        return
    c = rep.get("content", {})
    section("Body")
    print(f"  │ text/plain : {'yes' if c.get('has_text') else 'no'}   text/html : {'yes' if c.get('has_html') else 'no'}")
    print(f"  │ charsets   : {', '.join(c.get('charsets', [])) or '-'}")
    if c.get("urgency"):
        print(f"  │ urgency    : {color(', '.join(c['urgency'][:8]), C.ORANGE)}")
    if c.get("credential"):
        print(f"  │ harvesting : {color(', '.join(c['credential'][:8]), C.ORANGE)}")
    render_signals(rep, ["content"])
    parsed = _LAST.get("parsed")
    if parsed and confirm("Preview body text (safe plain-text rendering)?"):
        body = parsed.get("text") or html_to_text(parsed.get("html", ""))
        body = "".join(ch for ch in body if ch.isprintable() or ch in "\n\t")
        print()
        for ln in body.splitlines()[:60]:
            print(color("  │ " + _clip(ln, 100), C.DIM))
        if len(body.splitlines()) > 60:
            info(f"… {len(body.splitlines()) - 60} more lines")

def module_batch() -> None:
    print_header("Batch Directory Scan")
    d = ask("Directory containing .eml files", str(Path.cwd())).strip("'\"")
    rec = confirm("Recurse into subdirectories?", bool(CONFIG.get("recursive_dir", True)))
    paths, unread = find_emls(d, rec)
    for u in unread:
        warn(f"Not read: {u}")
    if not paths:
        err("No email files found.")
        return
    info(f"{len(paths)} message(s) found.")
    reps = run_batch(paths)
    render_batch_summary(reps)
    offer_export(reps, "batch")

def module_raw_headers() -> None:
    print_header("Paste Raw Headers")
    info("Paste the message headers (or full source). Finish with a line containing only '.'")
    lines = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == ".":
            break
        lines.append(ln)
    raw = "\n".join(lines).strip()
    if not raw:
        err("Nothing pasted.")
        return
    if "\n\n" not in raw:
        raw += "\n\n"
    try:
        parsed = parse_message_bytes(raw.encode("utf-8", "replace"), "<pasted>")
    except ParseError as e:
        err(str(e))
        return
    rep = analyze(parsed, headers_only=not bool(parsed.get("text") or parsed.get("html")))
    _LAST["report"], _LAST["parsed"] = rep, parsed
    render_report(rep)
    offer_export([rep], "pasted")

def module_domain() -> None:
    print_header("Domain Lookalike Checker")
    d = ask("Domain or URL to check").strip()
    if not d:
        return
    host = _host_from(d if "://" in d else "http://" + d)[0] or norm_domain(d)
    print()
    print(f"  │ Host        : {host}")
    print(f"  │ Registrable : {registrable(host)}")
    if idna_decode(host) != host:
        print(f"  │ Unicode     : {color(idna_decode(host), C.ORANGE)}")
    print(f"  │ Skeleton    : {skeleton(idna_decode(host))}")
    hits = lookalike_check(host)
    if hits:
        for h in hits:
            err(f"Imitates {h['legit']} ({h['technique']}, distance {h['distance']})")
    else:
        ok("No brand lookalike detected.")
    r = analyze_url({"url": d if "://" in d else "http://" + d, "source": "manual", "text": ""})
    for f, w, note in r["flags"]:
        if w > 0:
            warn(f"{f}: {note}")

def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report yet — run an analysis first.")
        return
    info(f"Last report: {rep.get('source', '')}  score {rep.get('score', 0)}")
    offer_export([rep])

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG.keys())
        for i, k in enumerate(keys, 1):
            v = CONFIG.get(k)
            vs = ", ".join(v) if isinstance(v, list) else str(v)
            print(f"  {color(f'[{i:>2}]', C.GREEN)} {k:<22} {color(_clip(vs, 50) or '-', C.CYAN)}")
        print(f"  {color('[ R]', C.YELLOW)} Reset to defaults")
        print(f"  {color('[ X]', C.RED)} Back")
        print()
        ch = ask("Select setting", "X").upper()
        if ch == "X":
            return
        if ch == "R":
            if confirm("Reset all settings?"):
                CONFIG.clear()
                CONFIG.update(_DEFAULT_CONFIG)
                CONFIG["trusted_domains"] = []
                CONFIG["extra_brands"] = []
                if save_config(CONFIG):
                    ok("Defaults restored.")
            continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice.")
            continue
        k = keys[int(ch) - 1]
        cur = CONFIG.get(k)
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            ok(f"{k} → {CONFIG[k]}")
        elif isinstance(cur, list):
            hint("Comma-separated list (brands as 'brand:dom1,dom2' or 'domain.com'; use ';' between brand entries)")
            v = ask(f"New value for {k}", ";".join(cur) if k == "extra_brands" else ",".join(cur))
            sep = ";" if k == "extra_brands" else ","
            CONFIG[k] = [x.strip() for x in v.split(sep) if x.strip()]
        elif isinstance(cur, (int, float)):
            v = ask(f"New value for {k}", str(cur))
            try:
                nv = type(cur)(v)
                if nv < 0:
                    raise ValueError
                CONFIG[k] = nv
            except ValueError:
                err("Must be a whole number from 0.")
                continue
        else:
            CONFIG[k] = ask(f"New value for {k}", str(cur))
        if not 0 < CONFIG["suspicious_at"] < CONFIG["phish_at"] <= 100:
            warn("suspicious_at must lie below phish_at, both from 1 to 100 — restoring defaults for both.")
            CONFIG["suspicious_at"], CONFIG["phish_at"] = 25, 55
        if save_config(CONFIG):
            ok(f"Saved → {_CONFIG_FILE}")

def module_about() -> None:
    print_header("About OPhishGuard")
    print()
    info(f"Version : {__version__}  — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Scoring model (max points per category)")
    for cat, (name, cap) in CATEGORIES.items():
        print(f"  │ {name:<22} {color('■' * (cap // 3), C.CYAN)} {cap}")
    print()
    hint(f"Verdict: <{CONFIG.get('suspicious_at')} benign · <{CONFIG.get('phish_at')} suspicious · ≥ likely-phish")
    hint("Trust signals (DMARC/DKIM pass, alignment) subtract points but cannot cancel critical red flags.")
    hint("Fully offline: no DNS, no HTTP, no URL fetching. Attachments are hashed, never opened.")
    hint("Defensive tool — analyse mail you received or are authorised to investigate.")
