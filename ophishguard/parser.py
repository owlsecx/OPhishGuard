

from __future__ import annotations
from .deps import Any, Dict, Header, List, Message, Path, Tuple, decode_header, email, hashlib, make_header, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# MESSAGE PARSER
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    """Raised for clean, user-facing parse failures."""

def _raw(value: Any) -> str:
    """Header text; bytes above 127 are read as UTF-8, as mail programs do."""
    if isinstance(value, Header):
        value = b"".join(b if isinstance(b, bytes) else b.encode() for b, _ in decode_header(value)).decode("utf-8", "replace")
    try:
        return str(value).encode("ascii", "surrogateescape").decode("utf-8", "replace")
    except UnicodeError:
        return str(value)

def decode_hdr(value: Any) -> str:
    """Decode RFC 2047 encoded-words safely, on one line."""
    if value is None:
        return ""
    s = _raw(value)
    try:
        s = str(make_header(decode_header(s))) if "=?" in s else s
    except Exception:
        pass
    return re.sub(r"\s*[\r\n]+\s*", " ", s)

def header_charsets(value: Any) -> List[str]:
    try:
        return [cs.lower() for _, cs in decode_header(str(value or "")) if cs]
    except Exception:
        return []

def _payload_text(part: Message) -> Tuple[str, str]:
    """Return (decoded text, charset) for a text part, never raising."""
    raw = part.get_payload(decode=True)
    if raw is None:
        p = part.get_payload()
        return (p if isinstance(p, str) else ""), ""
    cs = part.get_content_charset() or "utf-8"
    try:
        return raw.decode(cs, errors="replace"), cs
    except (LookupError, TypeError):
        return raw.decode("utf-8", errors="replace"), "utf-8 (fallback from " + str(cs) + ")"

def _filename(part: Message) -> str:
    fn = None
    try:
        fn = part.get_filename()
    except Exception:
        fn = None
    if not fn:
        ct_name = part.get_param("name", header="content-type")
        if isinstance(ct_name, tuple):
            ct_name = email.utils.collapse_rfc2231_value(ct_name)
        fn = ct_name
    return decode_hdr(fn) if fn else ""

_MAIL_HEADERS = {"from", "received", "message-id", "return-path", "authentication-results", "dkim-signature", "received-spf"}

def split_mbox(data: bytes) -> List[bytes]:
    """The messages of a mailbox file; any other file is one message."""
    if not data.startswith(b"From "):
        return [data]
    starts = [m.start() for m in re.finditer(rb"(?m)^From \S+ .*\d{4}.*\r?\n(?=[A-Za-z][\w-]*:)", data)]
    starts = [s for s in starts if s == 0 or data[:s].endswith((b"\n\n", b"\r\n\r\n"))]
    return [data[a:b] for a, b in zip(starts, starts[1:] + [len(data)])] or [data]

def parse_message_bytes(data: bytes, source: str = "<stdin>") -> Dict[str, Any]:
    """Parse raw RFC 5322 bytes into a normalized dict."""
    if not data or not data.strip():
        raise ParseError("Empty message.")
    # Handle mbox "From " separator lines and stray BOM
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith(b"From ") and b"\n" in data:
        first, rest = data.split(b"\n", 1)
        if b"@" in first or re.match(rb"From \S+ ", first):
            data = rest
    try:
        msg = email.message_from_bytes(data, policy=email.policy.compat32)
    except Exception as e:
        raise ParseError(f"Unparseable message: {e}")
    if not {k.lower() for k in msg.keys()} & _MAIL_HEADERS:
        raise ParseError("Outlook .msg file: save the message as .eml first." if data.startswith(b"\xd0\xcf\x11\xe0") else
                         "None of the headers every email has was found — is this really an email?")

    headers: List[Tuple[str, str]] = []
    for k, v in msg.items():
        headers.append((str(k), decode_hdr(v)))
    raw_headers: List[Tuple[str, str]] = [(str(k), _raw(v)) for k, v in msg.items()]

    text_parts: List[str] = []
    html_parts: List[str] = []
    charsets: List[str] = []
    attachments: List[Dict[str, Any]] = []
    parts_meta: List[Dict[str, Any]] = []
    defects: List[str] = [type(d).__name__ for d in getattr(msg, "defects", [])]

    for idx, part in enumerate(msg.walk()):
        ctype = (part.get_content_type() or "text/plain").lower()
        disp = (part.get("Content-Disposition", "") or "").split(";")[0].strip().lower()
        cte = (part.get("Content-Transfer-Encoding", "") or "").strip().lower()
        fname = _filename(part)
        for d in getattr(part, "defects", []):
            defects.append(type(d).__name__)
        parts_meta.append({"index": idx, "type": ctype, "disposition": disp or "-",
                           "encoding": cte or "-", "filename": fname})
        if part.is_multipart():
            continue
        is_attach = bool(fname) or disp == "attachment" or (
            not ctype.startswith("text/") and ctype != "message/rfc822" and disp != "inline"
            and not ctype.startswith("multipart/"))
        if ctype in ("text/plain", "text/html") and not is_attach:
            txt, cs = _payload_text(part)
            if cs:
                charsets.append(cs.lower())
            (html_parts if ctype == "text/html" else text_parts).append(txt)
            continue
        if ctype.startswith("text/") and disp != "attachment" and not fname:
            txt, cs = _payload_text(part)
            text_parts.append(txt)
            continue
        # ── attachment: hash bytes in memory only, never write / open / execute
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            payload = None
        if payload is None:
            p = part.get_payload()
            if isinstance(p, list):
                payload = b"".join(x.as_bytes() if isinstance(x, Message) else b"" for x in p)
            else:
                payload = (p or "").encode("utf-8", "replace") if isinstance(p, str) else b""
        attachments.append({
            "filename": fname or "(unnamed)",
            "content_type": ctype,
            "disposition": disp or "-",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "md5": hashlib.md5(payload).hexdigest(),
            "magic": sniff_magic(payload),
            "content_id": (part.get("Content-ID", "") or "").strip("<> "),
        })

    text = "\n".join(text_parts)
    html_body = "\n".join(html_parts)
    lim = int(CONFIG.get("max_body_chars", 2_000_000))
    notes = [f"only the first {lim:,} characters of a body were judged (setting max_body_chars)"] if max(len(text), len(html_body)) > lim else []
    if any(p["type"] == "message/rfc822" for p in parts_meta):
        notes.append("another message is attached: its text and links are judged here, its headers are not; save it and check it by itself")
    return {
        "source": source,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "headers": headers,
        "raw_headers": raw_headers,
        "msg": msg,
        "text": text[:lim],
        "html": html_body[:lim],
        "charsets": sorted(set(charsets)),
        "attachments": attachments,
        "parts": parts_meta,
        "defects": sorted(set(defects)),
        "notes": notes,
    }

def read_messages(path: str) -> List[Tuple[str, bytes]]:
    """(name, bytes) of every message in a file."""
    p = Path(path).expanduser()
    if not p.exists():
        raise ParseError(f"File not found: {p}")
    if not p.is_file():
        raise ParseError(f"Not a regular file: {p}")
    max_b = int(CONFIG.get("max_eml_mb", 50)) * 1024 * 1024
    try:
        with open(p, "rb") as f:
            data = f.read(max_b + 1)
    except OSError as e:
        raise ParseError(f"Cannot read {p}: {e.strerror}")
    if len(data) > max_b:
        raise ParseError(f"File larger than {max_b:,} bytes; raise max_eml_mb in settings.")
    parts = split_mbox(data)
    return [(str(p) if len(parts) == 1 else f"{p}#{i}", part) for i, part in enumerate(parts, 1)]

_MAGIC: List[Tuple[bytes, str]] = [
    (b"MZ", "PE/DOS executable"), (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP container (zip/docx/xlsx/jar/apk)"), (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"%PDF", "PDF document"),
    (b"\xd0\xcf\x11\xe0", "OLE2 compound (legacy Office / MSI)"),
    (b"\x1f\x8b", "gzip"), (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"), (b"{\\rtf", "RTF document"), (b"\xca\xfe\xba\xbe", "Mach-O / Java class"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"), (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)"),
    (b"MSCF", "Microsoft CAB"), (b"#!", "script (shebang)"),
]

def sniff_magic(b: bytes) -> str:
    if not b:
        return "empty"
    for sig, name in _MAGIC:
        if b.startswith(sig):
            return name
    if b[0x8001:0x8006] == b"CD001":
        return "ISO-9660 disk image"
    head = b[:512].lower()
    if b"<html" in head or b"<!doctype html" in head or b"<script" in head:
        return "HTML document"
    if b"<svg" in head:
        return "SVG image"
    try:
        b[:2048].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary/unknown"

def hget(parsed: Dict[str, Any], name: str) -> str:
    n = name.lower()
    for k, v in parsed["headers"]:
        if k.lower() == n:
            return v
    return ""

def hall(parsed: Dict[str, Any], name: str, raw: bool = False) -> List[str]:
    n = name.lower()
    src = parsed["raw_headers"] if raw else parsed["headers"]
    return [v for k, v in src if k.lower() == n]
