

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, os, re
from .scoring import VERDICTS, analyze_file, verdict_color
from .signals import _clip
from .ui import color, progress_bar, section, table

# ═══════════════════════════════════════════════════════════════
# BATCH — DIRECTORY SCAN
# ═══════════════════════════════════════════════════════════════

def find_emls(directory: str, recursive: bool = True) -> Tuple[List[Path], List[str]]:
    """(files with mail, folders that could not be read). A Maildir names its
    files "1700000000.M1P2.host:2,S", so the name alone does not tell."""
    out: List[Path] = []
    unread: List[str] = []
    for root, dirs, names in os.walk(Path(directory).expanduser(), onerror=lambda e: unread.append(f"{e.filename}: {e.strerror}")):
        if not recursive:
            dirs.clear()
        dirs.sort()
        for name in sorted(names):
            p = Path(root) / name
            if p.is_file() and (p.suffix.lower() in (".eml", ".rfc822", ".mail") or _looks_like_mail(p)):
                out.append(p)
    return out, unread

def _looks_like_mail(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    head = head[head.find(b"\n") + 1:] if head.startswith(b"From ") else head
    names = {n.lower() for n in re.findall(rb"(?m)^([A-Za-z][\w-]*):", re.split(rb"\r?\n\r?\n", head, maxsplit=1)[0])}
    return bool(re.match(rb"[A-Za-z][\w-]*:", head)) and len(names & {b"received", b"from", b"message-id", b"subject", b"return-path", b"date", b"to"}) > 1

def run_batch(paths: List[Path], headers_only: bool = False, live: bool = True) -> List[Dict[str, Any]]:
    reports = []
    total = len(paths)
    for i, p in enumerate(paths, 1):
        if live:
            print("\r" + progress_bar(i, total, label=_clip(p.name, 30)) + " " * 6, end="", flush=True)
        reports.extend(analyze_file(str(p), headers_only=headers_only))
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
