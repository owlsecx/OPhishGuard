

from __future__ import annotations
from .interrupt import single_interrupt
from .config import CONFIG_PROBLEMS
from .signals import plain
from .save import write_private
from .deps import Any, Dict, List, Optional, Path, argparse, json, os, re, sys, traceback
from .batch import find_emls, render_batch_summary
from .config import CONFIG
from .constants import __author__, __version__, __website__
from .domains import idna_decode, is_ip, norm_domain, registrable
from .export import report_to_csv, report_to_html, report_to_json, report_to_md, report_to_txt, urls_to_csv
from .menu import main_menu
from .parser import split_mbox
from .render import render_attachments, render_report, render_urls
from .reputation import lookalike_check, skeleton
from .scoring import analyze_bytes, analyze_file, error_report, verdict_color
from .signals import _clip
from . import ui
from .ui import C, color, section
from .urls import _host_from, analyze_url

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OPhishGuard --eml suspicious.eml                full analysis
  OPhishGuard --eml mail.eml --headers-only       header forensics + auth only
  OPhishGuard --eml mail.eml --urls               list extracted URLs (never fetched)
  OPhishGuard --eml mail.eml --json -o out.json   machine-readable report
  OPhishGuard --dir ~/quarantine --format csv -o triage.csv
  OPhishGuard --dir ~/Maildir -o report.html      page with every message (type from the file name)
  OPhishGuard --dir ./inbox --fail-on suspicious  exit 2 if any message ≥ suspicious
  cat mail.eml | OPhishGuard --eml -              read message from stdin
  OPhishGuard --check-domain paypa1-secure.com    lookalike test

exit codes: 0 ok · 1 error, or a message that could not be read · 2 --fail-on threshold reached or wrong option
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            write_private(p, text)
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def _fail_threshold(spec: str) -> Optional[int]:
    s = (spec or "").strip().lower()
    if not s:
        return None
    if s in ("suspicious", "sus"):
        return int(CONFIG.get("suspicious_at", 25))
    if s in ("likely-phish", "phish", "likely_phish"):
        return int(CONFIG.get("phish_at", 55))
    try:
        return int(s) if 0 <= int(s) <= 100 else None
    except ValueError:
        return None

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OPhishGuard",
        description=f"OPhishGuard {__version__} — defensive phishing email analyzer & header forensics "
                    f"(offline). {__author__} · {__website__}",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_argument_group("input")
    src.add_argument("--eml", metavar="FILE", action="append",
                     help="raw .eml / RFC 5322 message or mbox file ('-' = stdin); repeatable")
    src.add_argument("--dir", metavar="DIR", help="analyse every email file in a directory")
    src.add_argument("--no-recursive", action="store_true", help="do not recurse into subdirectories (--dir)")
    src.add_argument("--check-domain", metavar="DOMAIN", help="lookalike/format check for a domain or URL")
    mode = ap.add_argument_group("analysis")
    mode.add_argument("--headers-only", action="store_true", help="header forensics + auth only (skip body)")
    mode.add_argument("--urls", action="store_true", help="print extracted URLs with risk flags")
    mode.add_argument("--attachments", action="store_true", help="print attachment metadata + hashes")
    mode.add_argument("--resolve", action="store_true",
                      help="extra URL format checks only (no DNS, no network — kept offline by design)")
    mode.add_argument("--trust", metavar="DOMAIN", action="append", help="treat DOMAIN as trusted (repeatable)")
    out = ap.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="JSON output (same as --format json)")
    out.add_argument("--format", choices=["text", "txt", "md", "json", "csv", "html"], default=None,
                     help="output format (default: from the name of --output, else coloured text)")
    out.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    out.add_argument("-q", "--quiet", action="store_true", help="one line per message")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    out.add_argument("--fail-on", metavar="LEVEL",
                     help="exit 2 if any score ≥ LEVEL (suspicious | likely-phish | 0-100)")
    ap.add_argument("-v", "--version", action="version",
                    version=f"OPhishGuard {__version__} — Professional Edition ({__author__}, {__website__})")
    return ap

def _resolve_checks(rep: Dict[str, Any]) -> None:
    """--resolve: stricter offline syntax checks on hostnames (RFC 1035 label rules)."""
    for u in rep.get("urls", {}).get("urls", []):
        h = u.get("host", "")
        if not h or is_ip(h) or not h.isascii():
            continue
        bad = [l for l in h.split(".") if not re.fullmatch(r"(?!-)[a-z0-9-]{1,63}(?<!-)", l)]
        if bad or len(h) > 253:
            u["flags"].append(("invalid-hostname", 4, f"hostname violates RFC 1035 ({', '.join(bad[:3])})"))
            u["risk"] += 4

def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.no_color:
        ui._NO_COLOR = True
    if a.trust:
        CONFIG["trusted_domains"] = list(CONFIG.get("trusted_domains", [])) + a.trust
    fmt = "json" if a.json else a.format or {".json": "json", ".csv": "csv", ".md": "md", ".html": "html", ".htm": "html"}.get(
        Path(a.output or "").suffix.lower(), "text")
    thr = _fail_threshold(a.fail_on) if a.fail_on is not None else None
    if a.fail_on is not None and thr is None:
        ap.error(f"--fail-on takes suspicious, likely-phish or a number from 0 to 100, not {a.fail_on!r}")
    for problem in CONFIG_PROBLEMS:
        print(f"[!] {problem}", file=sys.stderr)
    if a.check_domain:
        d = a.check_domain
        url = d if "://" in d else "http://" + d
        host = _host_from(url)[0] or norm_domain(d)
        r = plain(analyze_url({"url": url, "source": "cli", "text": ""}))
        d, host = plain(d), plain(host)
        res = {"input": d, "host": host, "registrable": registrable(host), "unicode": idna_decode(host),
               "skeleton": skeleton(idna_decode(host)), "lookalikes": lookalike_check(host),
               "flags": [{"flag": f, "weight": w, "note": n} for f, w, n in r["flags"]]}
        if fmt == "json":
            return _emit(json.dumps(res, indent=2, ensure_ascii=False), a.output)
        lines = [f"host={host} registrable={res['registrable']} unicode={res['unicode']}"]
        lines += [f"LOOKALIKE {h['legit']} ({h['technique']}, d={h['distance']})" for h in res["lookalikes"]]
        lines += [f"flag {x['flag']} (+{x['weight']}): {x['note']}" for x in res["flags"] if x["weight"] > 0]
        if not res["lookalikes"]:
            lines.append("no brand lookalike detected")
        return _emit("\n".join(lines), a.output)
    reports: List[Dict[str, Any]] = []
    if a.eml:
        for e in a.eml:
            if e == "-":
                parts = split_mbox(sys.stdin.buffer.read())
                reports += [analyze_bytes(x, "<stdin>" if len(parts) == 1 else f"<stdin>#{n}", a.headers_only) for n, x in enumerate(parts, 1)]
            else:
                reports.extend(analyze_file(e, a.headers_only))
    if a.dir:
        paths, unread = find_emls(a.dir, not a.no_recursive)
        reports += [error_report(u.split(": ")[0], "folder not read: " + u.rsplit(": ", 1)[-1]) for u in unread]
        if not paths:
            print(f"[ERROR] no email files found in {a.dir}", file=sys.stderr)
            if not reports:
                return 1
        live = sys.stderr.isatty() and not a.quiet
        for i, p in enumerate(paths, 1):
            if live:
                print(f"\r[{i}/{len(paths)}] {plain(p.name)[:40]:<40}", end="", file=sys.stderr, flush=True)
            reports.extend(analyze_file(str(p), a.headers_only))
        if live and paths:
            print(file=sys.stderr)
    if not reports:
        ap.print_help()
        return 1
    if a.resolve:
        for r in reports:
            _resolve_checks(r)
    if fmt == "json":
        rc = _emit(report_to_json(reports), a.output)
    elif fmt == "csv":
        rc = _emit(urls_to_csv(reports) if a.urls else report_to_csv(reports), a.output)
    elif fmt == "md":
        rc = _emit(report_to_md(reports), a.output)
    elif fmt == "html":
        rc = _emit(report_to_html(reports), a.output)
    elif fmt == "txt" or a.output:
        rc = _emit(report_to_txt(reports), a.output)
    else:
        rc = 0
        for r in reports:
            if a.quiet:
                idn = r.get("identity", {})
                v = r.get("verdict", "?")
                print(color(f"{r.get('score', 0):>3} {v:<13}", verdict_color(v)) +
                      f" {r.get('source', '')}  {idn.get('from_addr', '')}  {_clip(idn.get('subject', ''), 60)}"
                      + (f"  ERROR: {r['error']}" if r.get("error") else ""))
                continue
            if (a.urls or a.attachments) and not r.get("error"):
                if len(reports) > 1:
                    section(r["source"])
                if a.urls:
                    render_urls(r, limit=10000)
                if a.attachments:
                    render_attachments(r)
            else:
                render_report(r)
        if len(reports) > 1 and not a.quiet:
            render_batch_summary(reports)
    if any(r.get("error") or r.get("errors") for r in reports):
        rc = 1
    if thr is not None and any(r.get("score", 0) >= thr for r in reports if not r.get("error")):
        return 2
    return rc

def main() -> None:
    single_interrupt()
    try:
        if len(sys.argv) > 1:
            sys.exit(cli_main())
        for problem in CONFIG_PROBLEMS:
            print(f"[!] {problem}", file=sys.stderr)
        main_menu()
    except EOFError:
        print()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW), file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:                     # "OPhishGuard … | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
