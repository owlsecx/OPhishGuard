

from __future__ import annotations
from .deps import Any, Dict, List, Tuple
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# SIGNAL MODEL
# ═══════════════════════════════════════════════════════════════
#
#  Every heuristic emits a "signal". A signal carries a weight (points
#  added to the phishing score; negative weights are trust signals that
#  pull the score down), a severity used purely for display, and a
#  plain-English explanation so the analyst can see *why*.

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "good"]

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "good": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "good": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

# category key → (display name, max points the category may contribute)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "headers":     ("Header Forensics",       30),
    "auth":        ("Authentication",         40),
    "sender":      ("Sender Reputation",      45),
    "urls":        ("URL Analysis",           45),
    "content":     ("Content Heuristics",     35),
    "attachments": ("Attachments",            45),
}

def signal(category: str, sid: str, weight: int, severity: str, title: str,
           detail: str = "", evidence: str = "") -> Dict[str, Any]:
    if severity not in _SEV_COLOR:
        severity = "info"
    if category not in CATEGORIES:
        category = "content"
    return {
        "category": category, "id": sid, "weight": int(weight),
        "severity": severity, "title": title, "detail": detail,
        "evidence": _clip(str(evidence), 300),
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

_VISIBLE = {c: f"\\x{c:02x}" for c in [*range(32), *range(127, 160)] if c not in (9, 10, 13)}
_VISIBLE.update({c: f"\\u{c:04x}" for c in [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]})
_VISIBLE.update({c: "\\udc%02x" % (c - 0xDC00) for c in range(0xDC80, 0xDD00)})

def plain(value: Any) -> Any:
    """What a stranger wrote may steer a terminal or turn text around: shown as codes, at any depth."""
    if isinstance(value, str):
        return value.translate(_VISIBLE)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(plain(v) for v in value)
    return value

def _clip(s: str, n: int = 120) -> str:
    s = s.replace("\r", " ").replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"
