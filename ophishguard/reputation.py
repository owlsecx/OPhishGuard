

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, re, unicodedata
from .config import CONFIG
from .domains import idna_decode, is_ip, is_trusted, norm_domain, registrable, tld_of
from .knowledge import ABUSED_HOSTS, BRANDS, FREEMAIL, HOMOGLYPHS, MULTI_GLYPHS, SUSPICIOUS_TLDS, ZERO_WIDTH, _BRAND_NOISE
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
    return sorted(found)

def legit_for_brand(domain: str, brand: str, brands: Dict[str, List[str]]) -> bool:
    r = registrable(domain)
    d = norm_domain(domain)
    for legit in brands.get(brand, []):
        if r == registrable(legit) or d == legit or d.endswith("." + legit):
            return True
    return False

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
    sk_label = skeleton(label)
    sk_full = skeleton(uni.rsplit(".", 1)[0] if "." in uni else uni)
    labels = [skeleton(x) for x in uni.split(".")[:-1]]
    for brand, legit in brands.items():
        if legit_for_brand(d, brand, brands):
            continue
        bsk = skeleton(brand)
        if len(bsk) < 3:
            continue
        legit0 = legit[0] if legit else brand
        # 1. exact skeleton collision (homoglyph / digit swap)
        if sk_label == bsk and label != brand:
            hits.append({"brand": brand, "legit": legit0, "technique": "homoglyph/char-substitution",
                         "distance": 0})
            continue
        # 2. edit distance on the registrable label (typosquat)
        if len(bsk) >= 5 and sk_label and sk_label != bsk:
            dist = levenshtein(sk_label, bsk, 2)
            if dist <= (1 if len(bsk) < 7 else 2):
                hits.append({"brand": brand, "legit": legit0, "technique": "typosquat (edit distance)",
                             "distance": dist})
                continue
        # 3. brand embedded in registrable label (combosquat: paypal-secure.com)
        stripped = _BRAND_NOISE.sub("", sk_label)
        if len(bsk) >= 4 and bsk in sk_label and sk_label != bsk:
            hits.append({"brand": brand, "legit": legit0, "technique": "combosquat (brand + words)",
                         "distance": len(sk_label) - len(bsk)})
            continue
        if len(bsk) >= 5 and stripped and stripped != sk_label and levenshtein(stripped, bsk, 1) <= 1:
            hits.append({"brand": brand, "legit": legit0, "technique": "combosquat (typo + words)",
                         "distance": 1})
            continue
        # 4. brand used as a subdomain of an unrelated domain (paypal.com.evil.tld)
        if len(bsk) >= 4 and any(l == bsk for l in labels[:-1]):
            hits.append({"brand": brand, "legit": legit0, "technique": "brand-as-subdomain",
                         "distance": 0})
            continue
        # 5. TLD swap: paypal.co / paypal-com.net
        if sk_label == bsk and reg not in [registrable(x) for x in legit]:
            hits.append({"brand": brand, "legit": legit0, "technique": "TLD swap", "distance": 0})
        _ = sk_full
    # keep the strongest few
    hits.sort(key=lambda h: (h["distance"], h["technique"] != "homoglyph/char-substitution"))
    return hits[:3]

def brand_in_text(s: str) -> List[str]:
    """Brands mentioned in a display name / subject (word-ish match on skeleton)."""
    if not s:
        return []
    sk = skeleton(s)
    words = set(re.findall(r"[a-z0-9]+", unicodedata.normalize("NFKC", s).lower()))
    out = []
    for brand in all_brands():
        if len(brand) < 3:
            continue
        if brand in words or (len(brand) >= 5 and skeleton(brand) in sk):
            out.append(brand)
    # "bank of america" / "wells fargo" / "american express"
    sp = re.sub(r"[^a-z]", "", s.lower())
    for brand in ("bankofamerica", "wellsfargo", "americanexpress"):
        if brand in sp and brand not in out:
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
        scr = scripts_in(uni)
        if scr and any(c.isascii() and c.isalpha() for c in uni):
            sig.append(signal("sender", "IDN-MIXED", 14, "high", "Mixed-script sender domain",
                              "Latin mixed with " + ", ".join(scr) + " characters — a homograph attack.", uni))
        hits = lookalike_check(fd)
        data["lookalikes"] = hits
        for h in hits[:1]:
            w = 25 if h["technique"].startswith(("homoglyph", "typosquat", "brand-as")) else 18
            sig.append(signal("sender", "LOOKALIKE", w, "critical" if w >= 25 else "high",
                              f"Lookalike of {h['legit']} ({h['technique']})",
                              f"Sender domain '{uni}' imitates the '{h['brand']}' brand but is not one of "
                              "its registered domains.", fd))
        if tld_of(fd) in SUSPICIOUS_TLDS:
            sig.append(signal("sender", "TLD", 5, "low", f"Sender uses high-abuse TLD .{tld_of(fd)}", "", fd))
        if registrable(fd) in ABUSED_HOSTS or any(fd.endswith("." + a) for a in ABUSED_HOSTS):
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
            h2 = lookalike_check(dom)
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
