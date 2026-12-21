

from __future__ import annotations
from .deps import Any, Dict, HTMLParser, List, Optional, Tuple, re

# ═══════════════════════════════════════════════════════════════
# HTML EXTRACTION (pure-parse, never rendered, never fetched)
# ═══════════════════════════════════════════════════════════════

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(\.0+)?(px|pt|em|%)?\s*(;|$)|"
    r"opacity\s*:\s*0(\.0+)?\s*(;|$)|max-height\s*:\s*0|height\s*:\s*0(px)?\s*;?\s*overflow\s*:\s*hidden|"
    r"color\s*:\s*(#fff(fff)?|white|transparent)\b", re.I)

class _MailHTML(HTMLParser):
    """Collects anchors, forms, scripts, hidden text, images and visible text."""

    _VOID = {"br", "img", "hr", "input", "meta", "link", "area", "base", "col", "wbr", "source"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[Dict[str, str]] = []
        self.forms: List[Dict[str, Any]] = []
        self.images: List[str] = []
        self.scripts = 0
        self.iframes: List[str] = []
        self.meta_refresh: List[str] = []
        self.base_href = ""
        self.text_parts: List[str] = []
        self.hidden_parts: List[str] = []
        self.inputs: List[Dict[str, str]] = []
        self._a_stack: List[Dict[str, str]] = []
        self._hidden_depth = 0
        self._stack: List[Tuple[str, bool]] = []
        self._in_script = False
        self._in_style = False
        self._form: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        style = a.get("style", "")
        hidden = bool(_HIDDEN_STYLE.search(style)) or "hidden" in a and tag != "input"
        if tag not in self._VOID:
            self._stack.append((tag, hidden))
            if hidden:
                self._hidden_depth += 1
        if tag == "a":
            rec = {"href": a.get("href", "").strip(), "text": "", "title": a.get("title", "")}
            self._a_stack.append(rec)
            self.links.append(rec)
        elif tag == "area" and a.get("href"):
            self.links.append({"href": a["href"].strip(), "text": a.get("alt", ""), "title": ""})
        elif tag == "form":
            self._form = {"action": a.get("action", "").strip(), "method": a.get("method", "get").lower(),
                          "inputs": []}
            self.forms.append(self._form)
        elif tag == "input":
            rec = {"type": a.get("type", "text").lower(), "name": a.get("name", "")}
            self.inputs.append(rec)
            if self._form is not None:
                self._form["inputs"].append(rec)
        elif tag == "img":
            if a.get("src"):
                self.images.append(a["src"].strip())
        elif tag in ("iframe", "frame", "embed", "object"):
            self.iframes.append(a.get("src", "") or a.get("data", ""))
        elif tag == "script":
            self.scripts += 1
            self._in_script = True
        elif tag == "style":
            self._in_style = True
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))
        elif tag == "base" and a.get("href"):
            self.base_href = a["href"].strip()

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "a" and self._a_stack:
            self._a_stack.pop()
        elif tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        # unwind to matching tag (tolerant of sloppy HTML)
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                for _, h in self._stack[i:]:
                    if h:
                        self._hidden_depth = max(0, self._hidden_depth - 1)
                del self._stack[i:]
                break
        if tag in ("p", "div", "tr", "li", "h1", "h2", "h3", "table"):
            self.text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_script or self._in_style:
            return
        if self._hidden_depth > 0:
            if data.strip():
                self.hidden_parts.append(data.strip())
            return
        self.text_parts.append(data)
        for rec in self._a_stack:
            rec["text"] += data

def parse_html(markup: str) -> _MailHTML:
    p = _MailHTML()
    try:
        p.feed(markup)
        p.close()
    except Exception:  # HTMLParser is tolerant, but never let a bad mail kill us
        pass
    for rec in p.links:
        rec["text"] = re.sub(r"\s+", " ", rec["text"]).strip()
    return p

def html_to_text(markup: str) -> str:
    p = parse_html(markup)
    txt = "".join(p.text_parts)
    txt = re.sub(r"[ \t\r\f\v]+", " ", txt)
    return re.sub(r"\n\s*\n+", "\n\n", txt).strip()
