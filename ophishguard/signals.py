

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

def _clip(s: str, n: int = 120) -> str:
    s = s.replace("\r", " ").replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"
