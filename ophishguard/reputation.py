

from __future__ import annotations
from .knowledge import BRAND_WORDS
from .knowledge import AMBIGUOUS_BRANDS
from .knowledge import GENERIC_CC
from .deps import Any, Dict, List, Tuple, re, unicodedata
from .config import CONFIG
from .domains import idna_decode, is_ip, is_trusted, norm_domain, registrable, tld_of
from .knowledge import ABUSED_HOSTS, BRANDS, FREEMAIL, HOMOGLYPHS, MULTI_GLYPHS, SUSPICIOUS_TLDS, ZERO_WIDTH
from .signals import signal

# ═══════════════════════════════════════════════════════════════
# SENDER REPUTATION — LOOKALIKES, HOMOGLYPHS, IDN (offline)
# ═══════════════════════════════════════════════════════════════

def all_brands() -> Dict[str, List[str]]:
    b = {k: list(v) for k, v in BRANDS.items()}
    for item in CONFIG.get("extra_brands", []) or []:
        # "brand:domain1,domain2"  or  "domain.com"
        if not isinstance(item, str) or not item.strip():
            continue
        if ":" in item:
            k, _, ds = item.partition(":")
            b.setdefault(k.strip().lower(), []).extend(d.strip().lower() for d in ds.split(",") if d.strip())
        else:
            d = item.strip().lower()
            b.setdefault(registrable(d).split(".")[0], []).append(d)
    return b

def skeleton(s: str) -> str:
    """Map confusables to a Latin skeleton for comparison."""
    s = unicodedata.normalize("NFKC", s or "").lower()
    out = []
    for ch in s:
        if ch in HOMOGLYPHS:
            out.append(HOMOGLYPHS[ch])
            continue
        dec = unicodedata.normalize("NFKD", ch)
        base = "".join(c for c in dec if not unicodedata.combining(c))
        out.append(base if base.isascii() else ch)
    s = "".join(out)
    for a, b in MULTI_GLYPHS:
        s = s.replace(a, b)
    return re.sub(r"[^a-z0-9]", "", s)

def levenshtein(a: str, b: str, cap: int = 4) -> int:
    """Damerau-Levenshtein (optimal string alignment), early-exit at cap."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: List[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb and prev2:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]

def scripts_in(s: str) -> List[str]:
    found = set()
    for ch in s:
        if ch.isascii() or not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        found.add(name.split(" ")[0])
    return sorted(found - {"LATIN", "MODIFIER"})

def _national(reg: str, legit: str) -> bool:
    """amazon.fr, paypal.com.mx: a brand's own name under a country, most likely its own site."""
    name, _, suffix = reg.partition(".")
    cc = suffix.rsplit(".", 1)[-1]
    return name == registrable(legit).split(".")[0] and len(cc) == 2 and cc.isalpha() and cc not in GENERIC_CC

def _typo(a: str, b: str) -> int:
    """Edit distance if it is one that a typing slip or a forger makes, else 0."""
    if a == b or not a or a[0] != b[0] and len(b) < 8:
        return 0
    dist = levenshtein(a, b, 2)
    if dist == 1 and len(b) >= 6 and b not in ("stripe", "google") or dist == 2 and len(b) >= 8 and a[0] == b[0]:
        return dist
    # short names that are words: only a doubled letter or two letters swapped
    if 5 <= len(b) and dist == 1 and (sorted(a) == sorted(b) or len(a) > len(b) and re.sub(r"(.)\1", r"\1", a) == re.sub(r"(.)\1", r"\1", b)):
        return dist
    return 0

def _combo(label: str, brand: str) -> bool:
    """Is the brand's name put together with other words in this label?"""
    bsk = skeleton(brand)
    words = [w for w in re.split(r"[-_]", label) if w]
    sk = [skeleton(w) for w in words]
    if brand not in AMBIGUOUS_BRANDS:
        return len(bsk) >= 4 and bsk in "".join(sk) or any(_typo(x, bsk) for x in sk) and len(sk) > 1
    joined = "".join(sk)
    if bsk not in joined or joined == bsk:
        return False
    before, _, after = joined.partition(bsk)
    return all(_trade(rest) for rest in (before, after))

def _trade(text: str) -> bool:
    """Is the text made of words such as "support", "login" or digits only?"""
    if not text:
        return True
    words = {skeleton(w) for w in BRAND_WORDS}
    return any(text[:n] in words and _trade(text[n:]) for n in range(1, len(text) + 1))

def legit_for_brand(domain: str, brand: str, brands: Dict[str, List[str]]) -> bool:
    r = registrable(domain)
    d = norm_domain(domain)
    for legit in brands.get(brand, []):
        if r == registrable(legit) or d == legit or d.endswith("." + legit) or _national(r, legit):
            return True
    return False

_WORDS = {"goggle", "goggles", "googol", "finance", "shopify"}
_STRONG = ("homoglyph", "typosquat", "brand-as")

def lookalike_check(domain: str) -> List[Dict[str, Any]]:
    """Return lookalike hits: {brand, legit, technique, distance}."""
    hits: List[Dict[str, Any]] = []
    d = norm_domain(domain)
    if not d or is_ip(d) or is_trusted(d):
        return hits
    brands = all_brands()
    uni = idna_decode(d)
    reg = registrable(uni)
    label = reg.split(".")[0] if reg else ""
    hosted = registrable(d).split(".", 1)[-1] in ABUSED_HOSTS
    sk_label = skeleton(label)
    subs = uni[: -len(reg)].strip(".").split(".") if reg and uni.endswith(reg) and uni != reg else []
    for brand, legit in brands.items():
        bsk = skeleton(brand)
        if len(bsk) < 3 or legit_for_brand(d, brand, brands):
            continue
        hit = None
        if sk_label == bsk and label != brand:
            hit = ("homoglyph/char-substitution", 0)
        elif sk_label == bsk:
            hit = ("brand name on a hosting service", 1) if hosted else ("TLD swap", 1)
        elif _typo(sk_label, bsk) and label not in _WORDS:
            hit = ("typosquat (edit distance)", _typo(sk_label, bsk))
        elif _combo(label, brand):
            hit = ("combosquat (brand + words)", 1 + abs(len(sk_label) - len(bsk)))
        else:
            for i, sub in enumerate(subs):
                follows = subs[i + 1] if i + 1 < len(subs) else ""
                if skeleton(sub) == bsk and (follows in ("com", "net", "org") or len(follows) == 2):
                    hit = ("brand-as-subdomain", 0)          # paypal.com.example.net
                elif skeleton(sub) == bsk and len(bsk) >= 4 or _combo(sub, brand):
                    hit = hit or ("brand in a subdomain", 5)  # so do companies with their own services
        if hit:
            hits.append({"brand": brand, "legit": legit[0] if legit else brand, "technique": hit[0], "distance": hit[1]})
    # keep the strongest few
    hits.sort(key=lambda h: (h["distance"], h["technique"] != "homoglyph/char-substitution"))
    return hits[:3]

def brand_in_text(s: str) -> List[str]:
    """Brands named in a display name, subject or link text, word by word."""
    if not s:
        return []
    s = "".join(c for c in unicodedata.normalize("NFKC", s) if c not in ZERO_WIDTH)
    words = [skeleton(w) for w in re.findall(r"[^\W_]+", s)]
    # "bank of america", "Pay Pal", "office 365"
    joined = set(words) | {"".join(words[i:i + n]) for n in (2, 3) for i in range(len(words) - n + 1)}
    trade = {skeleton(w) for w in BRAND_WORDS}
    out = []
    for brand in all_brands():
        bsk = skeleton(brand)
        if len(bsk) < 3 or bsk not in joined:
            continue
        if brand in AMBIGUOUS_BRANDS and not (len(words) == 1 and brand not in ("zain", "chase") or
                                              all(w == bsk or w in trade or w.isdigit() for w in words)):
            continue
        out.append(brand)
    return out

def analyze_sender(parsed: Dict[str, Any], idn: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sig: List[Dict[str, Any]] = []
    fd = idn.get("from_domain", "")
    data: Dict[str, Any] = {"from_domain": fd, "from_unicode": idna_decode(fd) if fd else "",
                            "lookalikes": [], "display_brands": [], "freemail": fd in FREEMAIL}
    brands = all_brands()
    if fd:
        if any(l.startswith("xn--") for l in fd.split(".")):
            sig.append(signal("sender", "IDN-PUNY", 10, "medium", "Sender domain uses punycode (IDN)",
                              f"Displayed as '{idna_decode(fd)}'. IDNs are frequently abused for "
                              "visually identical spoofs.", fd))
        uni = idna_decode(fd)
        # one label in two scripts; "пример.com" is none
        scr = next((scripts_in(l) for l in uni.split(".") if scripts_in(l) and re.search(r"[a-z]", l)), [])
        if scr:
            sig.append(signal("sender", "IDN-MIXED", 14, "high", "Mixed-script sender domain",
                              "Latin mixed with " + ", ".join(scr) + " characters — a homograph attack.", uni))
        hits = lookalike_check(fd)
        data["lookalikes"] = hits
        for h in hits[:1]:
            w = 25 if h["technique"].startswith(_STRONG) else 8 if h["technique"].startswith("brand in") else 18
            sig.append(signal("sender", "LOOKALIKE", w, "critical" if w >= 25 else "high" if w > 8 else "medium",
                              f"Lookalike of {h['legit']} ({h['technique']})",
                              f"Sender domain '{uni}' imitates the '{h['brand']}' brand but is not one of "
                              "its registered domains.", fd))
        if tld_of(fd) in SUSPICIOUS_TLDS:
            sig.append(signal("sender", "TLD", 5, "low", f"Sender uses high-abuse TLD .{tld_of(fd)}", "", fd))
        if any(fd.endswith("." + a) for a in ABUSED_HOSTS):
            sig.append(signal("sender", "FREEHOST", 8, "medium", "Sender domain on a free hosting platform",
                              "", fd))
        if len(fd.split(".")) >= 5:
            sig.append(signal("sender", "DEEP-SUB", 4, "low", "Sender domain has many subdomain levels", "", fd))
        if re.search(r"\d{4,}", registrable(fd)) or len(registrable(fd).split(".")[0]) > 25:
            sig.append(signal("sender", "RANDOM-DOM", 4, "low", "Sender domain looks machine-generated",
                              "Long label or long digit run.", fd))
        local = idn.get("from_addr", "").split("@")[0]
        if re.fullmatch(r"[a-z0-9]{14,}", local or "") and sum(c.isdigit() for c in local) >= 4:
            sig.append(signal("sender", "RANDOM-LOCAL", 3, "low", "Random-looking sender mailbox", "",
                              idn.get("from_addr", "")))
    # display-name spoofing
    name = idn.get("from_name", "")
    nb = brand_in_text(name)
    data["display_brands"] = nb
    for b in nb:
        if fd and not legit_for_brand(fd, b, brands) and not is_trusted(fd):
            w = 22 if fd in FREEMAIL else 18
            sig.append(signal("sender", "DISPLAY-SPOOF", w, "critical" if w > 20 else "high",
                              f"Display name claims '{b}' but sender domain is {fd}",
                              "The friendly name impersonates a brand the sending domain does not belong to"
                              + (" (and it is a free webmail account)." if fd in FREEMAIL else "."),
                              f"\"{name}\" <{idn.get('from_addr', '')}>"))
            break
    if name and ZERO_WIDTH and any(c in name for c in ZERO_WIDTH):
        sig.append(signal("sender", "NAME-ZW", 8, "medium", "Invisible characters in display name",
                          "Zero-width characters are used to defeat brand-name filters.", repr(name)))
    if name and scripts_in(name) and re.search(r"[a-zA-Z]", name):
        # mixed script inside a brand-ish name
        if skeleton(name) != re.sub(r"[^a-z0-9]", "", name.lower()) and brand_in_text(name):
            sig.append(signal("sender", "NAME-HOMO", 8, "medium", "Homoglyphs in display name", "", name))
    for label, dom in (("Reply-To", idn.get("reply_domain", "")), ("Return-Path", idn.get("return_domain", ""))):
        if dom and dom != fd:
            h2 = [h for h in lookalike_check(dom) if not h["technique"].startswith("brand in")]
            if h2:
                sig.append(signal("sender", "LOOKALIKE-AUX", 12, "high",
                                  f"{label} domain is a lookalike of {h2[0]['legit']}",
                                  f"Technique: {h2[0]['technique']}.", dom))
    if fd in FREEMAIL and not nb:
        sig.append(signal("sender", "FREEMAIL", 2, "info", "Sent from a free webmail account", "", fd))
    if fd and is_trusted(fd):
        sig.append(signal("sender", "TRUSTED", -10, "good", "Sender domain is on your trusted list", "", fd))
    subj_brands = brand_in_text(idn.get("subject", ""))
    for b in subj_brands:
        if fd and not legit_for_brand(fd, b, brands) and b not in nb and not is_trusted(fd):
            sig.append(signal("sender", "SUBJ-BRAND", 5, "low",
                              f"Subject mentions '{b}' but sender is unrelated ({fd})", "",
                              idn.get("subject", "")))
            break
    return sig, data
