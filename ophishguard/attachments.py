

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, re
from .html import html_to_text
from .knowledge import RISKY_EXT_CONTAINER, RISKY_EXT_CRITICAL, RISKY_EXT_MACRO, RISKY_EXT_MEDIUM, _BENIGN_LOOK_EXT
from .signals import signal

# ═══════════════════════════════════════════════════════════════
# ATTACHMENTS (metadata only — never written, opened or executed)
# ═══════════════════════════════════════════════════════════════

_MIME_EXEC = ("application/x-msdownload", "application/x-dosexec", "application/x-executable",
              "application/x-msdos-program", "application/x-sh", "application/java-archive",
              "application/hta", "application/x-ms-shortcut", "application/vnd.ms-htmlhelp",
              "application/x-ms-installer", "application/x-msi", "application/javascript",
              "text/javascript", "application/x-javascript", "text/vbscript")

def _exts(name: str) -> List[str]:
    n = name.strip().strip(".").lower()
    n = re.sub(r"[\u202e\u202d\u200e\u200f]", "", n)
    parts = n.split(".")
    return [p.strip() for p in parts[1:]]

def analyze_attachment(a: Dict[str, Any]) -> Dict[str, Any]:
    name = a.get("filename", "")
    exts = _exts(name)
    ext = exts[-1] if exts else ""
    flags: List[Tuple[str, int, str]] = []
    if "\u202e" in name or "\u202d" in name:
        flags.append(("rtlo", 25, "right-to-left override hides the real extension"))
    if ext in RISKY_EXT_CRITICAL:
        flags.append(("exec", 30, f".{ext} is directly executable"))
    elif ext in RISKY_EXT_MACRO:
        flags.append(("macro", 22, f".{ext} is a macro-enabled Office document"))
    elif ext in RISKY_EXT_CONTAINER:
        flags.append(("container", 10, f".{ext} archive/disk image can smuggle executables past filters"))
    elif ext in RISKY_EXT_MEDIUM:
        if ext in ("html", "htm", "shtml", "xhtml", "svg"):
            flags.append(("html-attach", 15, f".{ext} attachment can render a local phishing page / smuggle files"))
        elif ext == "one":
            flags.append(("onenote", 15, "OneNote files are a common malware dropper"))
        elif ext in ("doc", "xls", "ppt", "rtf"):
            flags.append(("legacy-office", 6, f".{ext} legacy Office format may contain macros/exploits"))
        else:
            flags.append(("doc", 1, f".{ext} document"))
    if len(exts) >= 2 and exts[-2] in _BENIGN_LOOK_EXT and (ext in RISKY_EXT_CRITICAL or ext in RISKY_EXT_MACRO
                                                           or ext in ("html", "htm", "zip", "iso", "img")):
        flags.append(("double-ext", 15, f"double extension '.{exts[-2]}.{ext}' masks the real type"))
    if re.search(r"\s{5,}\.\w+$", name):
        flags.append(("padded", 10, "whitespace padding pushes the real extension out of view"))
    magic = a.get("magic", "")
    if magic in ("PE/DOS executable", "ELF executable", "Mach-O executable", "Windows shortcut (LNK)") \
            and ext not in RISKY_EXT_CRITICAL:
        flags.append(("magic-exec", 30, f"content is a {magic} despite the .{ext or '?'} name"))
    if magic == "HTML document" and ext not in ("html", "htm", "shtml", "xhtml"):
        flags.append(("magic-html", 12, f"content is HTML despite the .{ext or '?'} name"))
    if magic.startswith("ZIP") and ext not in RISKY_EXT_CONTAINER and ext not in (
            "docx", "xlsx", "pptx", "odt", "ods", "odp", "odg", "ott", "jar", "apk", "epub", "docm", "xlsm", "pptm", "xlsb", "dotx", "dotm",
            "xltx", "xltm", "xlam", "potx", "potm", "ppsx", "ppsm", "vsdx", "kmz", "xps", "oxps", "pages", "numbers", "key", "xpi", "whl", "3mf", "cbz"):
        flags.append(("magic-zip", 8, f"ZIP content behind a .{ext or '?'} name"))
    if magic.startswith("OLE2") and ext in ("pdf", "jpg", "png", "txt"):
        flags.append(("magic-ole", 12, f"OLE/Office content behind a .{ext} name"))
    if magic == "ISO-9660 disk image" and ext not in ("iso", "img"):
        flags.append(("magic-iso", 15, "ISO disk image behind another name"))
    ct = a.get("content_type", "")
    if ct in _MIME_EXEC and not any(f[0] in ("exec", "magic-exec") for f in flags):
        flags.append(("mime-exec", 20, f"declared type {ct} is executable"))
    if a.get("size", 0) == 0:
        flags.append(("empty", 1, "zero-byte attachment"))
    if name == "(unnamed)" and not ct.startswith("image/"):
        flags.append(("unnamed", 2, "attachment without a filename"))
    return {**a, "ext": ext, "flags": flags, "risk": sum(w for _, w, _ in flags)}

def analyze_attachments(parsed: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    atts = [analyze_attachment(a) for a in parsed.get("attachments", [])]
    data = {"count": len(atts), "attachments": atts}
    sev_for = lambda w: "critical" if w >= 25 else "high" if w >= 12 else "medium" if w >= 6 else "low"
    for a in atts:
        if not a["flags"]:
            continue
        top = max(a["flags"], key=lambda f: f[1])
        w = min(45, sum(f[1] for f in a["flags"]))
        if w <= 1:
            continue
        sig.append(signal("attachments", "ATT-" + top[0].upper(), w, sev_for(w),
                          f"Risky attachment: {a['filename']}",
                          "; ".join(f[2] for f in a["flags"]),
                          f"{a['content_type']} {a['size']:,}B sha256={a['sha256'][:16]}…"))
    if any(a["ext"] in RISKY_EXT_CONTAINER for a in atts) and re.search(
            r"\b(password|passcode|pwd)\s*(is|[:=])[\s:=]*\S{3,}", (parsed.get("text", "") + html_to_text(parsed.get("html", "") or "")), re.I):
        sig.append(signal("attachments", "ATT-PWZIP", 15, "high",
                          "Archive with a password supplied in the body",
                          "Encrypted archives defeat attachment scanning — a classic malware delivery trick."))
    return sig, data
