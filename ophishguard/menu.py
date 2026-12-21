

from __future__ import annotations
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_attachments, module_auth, module_batch, module_content, module_domain, module_export_last, module_full, module_headers, module_quick, module_raw_headers, module_sender, module_settings, module_urls
from . import ui
from .ui import C, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Analysis",       "parse .eml → every check + score"),
    ("2",  C.GREEN,   "Quick Verdict",       "score, verdict and top reasons"),
    ("3",  C.CYAN,    "Header Forensics",    "Received chain, Return-Path, Message-ID"),
    ("4",  C.CYAN,    "Authentication",      "SPF / DKIM / DMARC / ARC + alignment"),
    ("5",  C.CYAN,    "Sender Reputation",   "lookalikes, homoglyphs, display-name spoof"),
    ("6",  C.CYAN,    "URL Analysis",        "mismatched links, shorteners, IPs (offline)"),
    ("7",  C.CYAN,    "Content Heuristics",  "urgency, harvesting, hidden text, forms"),
    ("8",  C.CYAN,    "Attachment Triage",   "risky types, double ext, SHA-256"),
    ("9",  C.MAGENTA, "Batch Directory",     "scan a folder of .eml files"),
    ("10", C.MAGENTA, "Paste Raw Headers",   "analyse pasted header block"),
    ("11", C.MAGENTA, "Domain Checker",      "test a domain/URL for lookalikes"),
    ("12", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV + clipboard"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, trusted domains, brands ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_full, "2": module_quick, "3": module_headers, "4": module_auth,
    "5": module_sender, "6": module_urls, "7": module_content, "8": module_attachments,
    "9": module_batch, "10": module_raw_headers, "11": module_domain, "12": module_export_last,
    "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:  # never crash the menu
                err(f"Unexpected error: {type(e).__name__}: {e}")
            try:
                pause()
            except (EOFError, KeyboardInterrupt):
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
