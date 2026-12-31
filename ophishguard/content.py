

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, base64, binascii, re, unicodedata
from .domains import same_org
from .html import html_to_text
from .knowledge import CREDENTIAL_TERMS, URGENCY_TERMS, ZERO_WIDTH
from .parser import header_charsets, hget, sniff_magic
from .signals import _clip, signal
from .urls import _host_from

# ═══════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════
# CONTENT HEURISTICS
# ═══════════════════════════════════════════════════════════════

_B64_BLOB = re.compile(r"(?:[A-Za-z0-9+/]{4}){60,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

def _luhn(number: str) -> bool:
    digits = [int(c) for c in reversed(number) if c.isdigit()]
    return sum(d if i % 2 == 0 else d * 2 - 9 * (d > 4) for i, d in enumerate(digits)) % 10 == 0 and len(set(digits)) > 1

def _match_terms(text: str, terms: List[Tuple[str, int]]) -> List[Tuple[str, int]]:
    hits = []
    for pat, w in terms:
        m = re.search(pat, text, re.I)
        if m:
            hits.append((m.group(0), w))
    return hits

def analyze_content(parsed: Dict[str, Any], idn: Dict[str, Any], hp: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    html_body = parsed.get("html", "") or ""
    text = parsed.get("text", "") or ""
    visible = html_to_text(html_body) if html_body else ""
    corpus = " ".join([idn.get("subject", ""), text, visible])
    corpus_n = unicodedata.normalize("NFKC", corpus)
    corpus_n = "".join(c for c in corpus_n if c not in ZERO_WIDTH)
    urg = _match_terms(corpus_n, URGENCY_TERMS)
    cred = _match_terms(corpus_n, CREDENTIAL_TERMS)
    data: Dict[str, Any] = {"urgency": [h for h, _ in urg], "credential": [h for h, _ in cred],
                            "chars": len(corpus), "has_html": bool(html_body), "has_text": bool(text.strip())}
    if urg:
        w = min(15, sum(x for _, x in urg))
        sig.append(signal("content", "URGENCY", w, "high" if w >= 10 else "medium",
                          f"Urgency / threat language ({len(urg)} cue{'s' if len(urg) > 1 else ''})",
                          "Pressure tactics push the victim to act before thinking.",
                          ", ".join(sorted({h.lower() for h, _ in urg})[:8])))
    if cred:
        w = min(18, sum(x for _, x in cred))
        sig.append(signal("content", "CRED-HARVEST", w, "high" if w >= 10 else "medium",
                          f"Credential / payment harvesting language ({len(cred)} cue{'s' if len(cred) > 1 else ''})",
                          "Asks the recipient to verify, log in, pay or disclose secrets.",
                          ", ".join(sorted({h.lower() for h, _ in cred})[:8])))
    subj = idn.get("subject", "")
    if subj and (re.search(r"^(re|fwd?):", subj, re.I) and not hget(parsed, "In-Reply-To")
                 and not hget(parsed, "References")):
        sig.append(signal("content", "FAKE-REPLY", 6, "medium", "Subject fakes a reply/forward",
                          "'RE:/FW:' prefix without In-Reply-To/References — fake thread to build trust.", subj))
    if subj and sum(1 for c in subj if c.isupper()) > 12 and subj.upper() == subj:
        sig.append(signal("content", "SUBJ-CAPS", 2, "low", "ALL-CAPS subject", "", subj))
    if subj and re.search(r"[\U0001F300-\U0001FAFF\u26A0\u2757\u203C]", subj):
        sig.append(signal("content", "SUBJ-EMOJI", 1, "info", "Alarm emoji in subject", "", subj))
    # charsets
    cs = set(parsed.get("charsets", [])) | set(header_charsets(hget(parsed, "Subject"))) \
        | set(header_charsets(hget(parsed, "From")))
    cs = {c for c in cs if c not in ("us-ascii", "ascii")}
    norm = {re.sub(r"[^a-z0-9]", "", c) for c in cs}
    data["charsets"] = sorted(cs)
    if len(norm - {"utf8"}) >= 2 or (len(norm) >= 3):
        sig.append(signal("content", "MIXED-CHARSET", 4, "low", "Multiple character sets in one message",
                          "Mixing charsets helps evade keyword filters.", ", ".join(sorted(cs))))
    # inside words of a script that has no use for them; newsletters fill their preview line with them
    zw = len(re.findall(rf"(?<=[A-Za-z])[{ZERO_WIDTH}]+(?=[A-Za-z])", corpus))
    if zw >= 3:
        sig.append(signal("content", "ZERO-WIDTH", 8, "medium", f"Words split by invisible characters ({zw})",
                          "Invisible characters split words so filters cannot match them."))
    if hp is not None:
        hidden = " ".join(hp.hidden_parts)
        data["hidden_text_chars"] = len(hidden)
        words = re.findall(r"[^\W_]{2,}", hidden)
        if len(words) > 60:                     # a preview line for the list of mails is shorter
            sig.append(signal("content", "HIDDEN-TEXT", 8, "medium", "Hidden text in HTML body",
                              "display:none / zero-size / white-on-white text is used to poison spam "
                              "classifiers with benign words.", _clip(hidden, 120)))
        ext_forms = []
        for f in hp.forms:
            act = f.get("action", "")
            h, _ = _host_from(act) if act else ("", None)
            has_pw = any(i["type"] == "password" for i in f.get("inputs", []))
            if act and h and not (idn.get("from_domain") and same_org(h, idn["from_domain"])):
                ext_forms.append((act, has_pw))
            elif has_pw:
                ext_forms.append((act or "(no action)", True))
        if ext_forms:
            pw = any(p for _, p in ext_forms)
            sig.append(signal("content", "HTML-FORM", 22 if pw else 14, "critical" if pw else "high",
                              "HTML form inside the email" + (" collecting a password" if pw else
                                                              " posting to an external host"),
                              "Legitimate senders never ask you to submit data directly from an email.",
                              ext_forms[0][0]))
        elif hp.forms:
            sig.append(signal("content", "HTML-FORM-LOCAL", 5, "low", "HTML form inside the email", "", ""))
        if any(i["type"] == "password" for i in hp.inputs) and not hp.forms:
            sig.append(signal("content", "PW-INPUT", 15, "high", "Password input field in email body", "", ""))
        if hp.scripts:
            sig.append(signal("content", "SCRIPT", 10, "high", f"<script> elements in HTML ({hp.scripts})",
                              "Mail clients block scripts; their presence signals a malicious or "
                              "browser-targeted payload."))
        if hp.iframes:
            sig.append(signal("content", "IFRAME", 6, "medium", "iframe/embed/object in HTML", "",
                              hp.iframes[0]))
        if hp.meta_refresh:
            sig.append(signal("content", "META-REFRESH", 8, "medium", "Meta-refresh redirect in HTML", "",
                              hp.meta_refresh[0]))
        if hp.base_href:
            sig.append(signal("content", "BASE-HREF", 5, "medium", "<base href> rewrites all relative links",
                              "Used to hide the real destination of links.", hp.base_href))
        if re.search(r"<[^>]*\son(load|error|click|mouseover)\s*=", html_body, re.I):
            sig.append(signal("content", "JS-EVENT", 6, "medium", "Inline JavaScript event handlers", "", ""))
        img_only = html_body and len(visible.strip()) < 40 and len(hp.images) >= 1
        if img_only:
            sig.append(signal("content", "IMAGE-ONLY", 6, "medium", "Image-only email (almost no text)",
                              "Text rendered as an image evades content filters.", ""))
    # base64 blobs in visible text / html (outside attachments)
    blob_src = html_body + "\n" + text
    # pictures inside the HTML and long tracking links are no hidden payload
    blob_text = re.sub(r"data:(?:image/(?!svg)|font/)[\w.+-]+;base64,[A-Za-z0-9+/=\s]+|\b(?:https?://|www\.)[^\s<>\"']+", " ", blob_src)
    blobs = [m.group(0) for m in _B64_BLOB.finditer(blob_text)]
    big = []
    for b in blobs[:20]:
        try:
            dec = base64.b64decode(b[: (len(b) // 4) * 4], validate=False)
        except (binascii.Error, ValueError):
            continue
        big.append((len(b), sniff_magic(dec)))
    if big:
        kinds = sorted({k for _, k in big})
        bad = any(k in ("PE/DOS executable", "HTML document", "ZIP container (zip/docx/xlsx/jar/apk)",
                        "ELF executable") for k in kinds)
        sig.append(signal("content", "B64-BLOB", 12 if bad else 4, "high" if bad else "low",
                          f"Embedded base64 blob(s) in body ({len(big)})",
                          "Encoded payloads in the body (not as an attachment) — " + ", ".join(kinds), ""))
    if re.search(r"data:text/html|data:application/", blob_src, re.I):
        sig.append(signal("content", "DATA-HTML", 10, "high", "Embedded data:text/html or application payload",
                          "", ""))
    if html_body and not text.strip() and len(html_body) > 0:
        sig.append(signal("content", "HTML-ONLY", 1, "info", "HTML-only message (no text/plain part)", "", ""))
    cards = [m for m in re.findall(r"(?<!\d)\d(?:[ -]?\d){12,15}(?!\d)", corpus) if _luhn(m)]
    if cards and re.search(r"\b(cvv|card)\b", corpus, re.I):
        sig.append(signal("content", "CARD", 6, "medium", "A payment card number stands in the text", "", ""))
    greet = re.search(r"\b(dear|hello|hi)\s+([\w.+-]+@[\w.-]+)", corpus, re.I)
    if greet:
        sig.append(signal("content", "GREET-EMAIL", 4, "low", "Greets recipient by email address",
                          "Automated kits address you by mailbox rather than by name.", greet.group(0)))
    if re.search(r"\bunsubscribe\b", corpus, re.I) and hget(parsed, "List-Unsubscribe"):
        sig.append(signal("content", "LIST-UNSUB", -2, "good", "Proper List-Unsubscribe header", "", ""))
    return sig, data
