

from __future__ import annotations
from .deps import Any, Dict, List, Path, re
from .scoring import VERDICTS, analyze_file, verdict_color
from .signals import _clip
from .ui import color, progress_bar, section, table

# ═══════════════════════════════════════════════════════════════
# BATCH — DIRECTORY SCAN
# ═══════════════════════════════════════════════════════════════

_MAIL_EXT = {".eml", ".msg.eml", ".txt", ".mbox_part", ".mail", ".rfc822", ""}

def find_emls(directory: str, recursive: bool = True) -> List[Path]:
    d = Path(directory).expanduser()
    if not d.is_dir():
        return []
    it = d.rglob("*") if recursive else d.glob("*")
    out = []
    for p in it:
        try:
            if p.is_file() and (p.suffix.lower() in (".eml", ".rfc822", ".mail") or
                                (p.suffix == "" and _looks_like_mail(p))):
                out.append(p)
        except OSError:
            continue
        if len(out) >= 10000:
            break
    return sorted(out)

def _looks_like_mail(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            head = f.read(2048)
    except OSError:
        return False
    return bool(re.search(rb"(?im)^(received|from|message-id|subject|return-path):", head))

def run_batch(paths: List[Path], headers_only: bool = False, live: bool = True) -> List[Dict[str, Any]]:
    reports = []
    total = len(paths)
    for i, p in enumerate(paths, 1):
        if live:
            print("\r" + progress_bar(i, total, label=_clip(p.name, 30)) + " " * 6, end="", flush=True)
        reports.append(analyze_file(str(p), headers_only=headers_only))
    if live and total:
        print()
    return reports

def render_batch_summary(reports: List[Dict[str, Any]]) -> None:
    section(f"Batch summary ({len(reports)} messages)")
    rows = []
    for r in sorted(reports, key=lambda x: -x.get("score", 0)):
        v = r.get("verdict", "?")
        idn = r.get("identity", {})
        rows.append([_clip(Path(r.get("source", "")).name, 30),
                     color(f"{r.get('score', 0):>3}", verdict_color(v)),
                     color(v, verdict_color(v)),
                     _clip(idn.get("from_addr", "") or "-", 30),
                     _clip(idn.get("subject", "") or r.get("error", "") or "-", 40)])
    table(["File", "Score", "Verdict", "From", "Subject"], rows, max_col=42)
    counts = {v: sum(1 for r in reports if r.get("verdict") == v) for v in VERDICTS + ("error",)}
    print()
    print("  " + "   ".join(color(f"{k}: {n}", verdict_color(k)) for k, n in counts.items() if n))
