

from __future__ import annotations
from .deps import Dict, List, Tuple, re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE (offline)
# ═══════════════════════════════════════════════════════════════

# brand keyword → legitimate registrable domains
BRANDS: Dict[str, List[str]] = {
    "paypal":      ["paypal.com", "paypal.me", "paypalobjects.com"],
    "apple":       ["apple.com", "icloud.com", "me.com"],
    "icloud":      ["icloud.com", "apple.com"],
    "microsoft":   ["microsoft.com", "microsoftonline.com", "live.com", "outlook.com",
                    "office.com", "office365.com", "hotmail.com", "sharepoint.com"],
    "office365":   ["office.com", "office365.com", "microsoft.com", "microsoftonline.com"],
    "outlook":     ["outlook.com", "microsoft.com", "live.com", "office.com"],
    "onedrive":    ["onedrive.com", "live.com", "microsoft.com", "sharepoint.com"],
    "google":      ["google.com", "gmail.com", "googlemail.com", "youtube.com",
                    "accounts.google.com", "googleusercontent.com"],
    "gmail":       ["gmail.com", "google.com", "googlemail.com"],
    "amazon":      ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ae", "amazon.sa",
                    "amazonaws.com", "amazonses.com", "a2z.com"],
    "netflix":     ["netflix.com", "nflxext.com"],
    "facebook":    ["facebook.com", "facebookmail.com", "fb.com", "meta.com"],
    "instagram":   ["instagram.com", "facebookmail.com", "meta.com"],
    "whatsapp":    ["whatsapp.com", "whatsapp.net", "meta.com"],
    "meta":        ["meta.com", "facebook.com", "facebookmail.com"],
    "linkedin":    ["linkedin.com", "licdn.com"],
    "twitter":     ["twitter.com", "x.com"],
    "dropbox":     ["dropbox.com", "dropboxmail.com"],
    "docusign":    ["docusign.com", "docusign.net"],
    "adobe":       ["adobe.com", "adobesign.com", "echosign.com"],
    "dhl":         ["dhl.com", "dhl.de", "dhl.co.uk"],
    "fedex":       ["fedex.com"],
    "ups":         ["ups.com"],
    "usps":        ["usps.com"],
    "aramex":      ["aramex.com"],
    "chase":       ["chase.com", "jpmorgan.com"],
    "wellsfargo":  ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com", "bofa.com"],
    "citibank":    ["citi.com", "citibank.com"],
    "hsbc":        ["hsbc.com", "hsbc.co.uk"],
    "barclays":    ["barclays.com", "barclays.co.uk"],
    "americanexpress": ["americanexpress.com", "aexp.com"],
    "amex":        ["americanexpress.com", "aexp.com"],
    "visa":        ["visa.com"],
    "mastercard":  ["mastercard.com"],
    "stripe":      ["stripe.com"],
    "coinbase":    ["coinbase.com"],
    "binance":     ["binance.com"],
    "steam":       ["steampowered.com", "steamcommunity.com"],
    "github":      ["github.com", "githubusercontent.com"],
    "zoom":        ["zoom.us", "zoom.com"],
    "slack":       ["slack.com"],
    "spotify":     ["spotify.com"],
    "ebay":        ["ebay.com", "ebay.co.uk"],
    "alibaba":     ["alibaba.com", "aliexpress.com"],
    "yahoo":       ["yahoo.com", "yahoo.net"],
    "irs":         ["irs.gov"],
    "kfh":         ["kfh.com"],
    "nbk":         ["nbk.com"],
    "zain":        ["zain.com"],
    "stc":         ["stc.com.sa", "stc.com.kw"],
}

URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "lnkd.in",
    "s.id", "v.gd", "bl.ink", "short.io", "clck.ru", "qrco.de", "u.to", "x.co",
    "soo.gd", "shorte.st", "adf.ly", "bc.vc", "trib.al", "dlvr.it", "surl.li",
    "tr.im", "mcaf.ee", "su.pr", "0rz.tw", "1url.com", "tinylink.net", "linktr.ee",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "work", "gq", "ml", "cf", "ga", "tk",
    "buzz", "rest", "fit", "cam", "monster", "country", "kim", "loan", "men", "date",
    "racing", "download", "stream", "review", "party", "trade", "win", "bid", "cricket",
    "science", "accountant", "faith", "icu", "cyou", "sbs", "quest", "bar", "beauty",
    "support", "live", "online", "site", "website", "space", "fun", "shop", "store",
    "lol", "pw", "cc", "su", "ws", "info", "biz", "best", "surf", "tokyo", "uno",
}

# Free hosting / dynamic DNS / abused platforms often used for phishing landing pages
ABUSED_HOSTS = {
    "000webhostapp.com", "weebly.com", "wixsite.com", "firebaseapp.com", "web.app",
    "pages.dev", "workers.dev", "netlify.app", "vercel.app", "glitch.me", "repl.co",
    "herokuapp.com", "blogspot.com", "github.io", "duckdns.org", "no-ip.org",
    "ddns.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "sites.google.com",
    "forms.gle", "typeform.com", "jotform.com", "formstack.com", "ipfs.io",
    "dweb.link", "r2.dev", "azurewebsites.net", "windows.net", "storage.googleapis.com",
    "s3.amazonaws.com", "myshopify.com", "square.site", "godaddysites.com",
}

FREEMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "aol.com", "icloud.com", "me.com", "mail.com", "gmx.com", "gmx.de", "yandex.ru",
    "yandex.com", "protonmail.com", "proton.me", "zoho.com", "mail.ru", "qq.com",
    "163.com", "tutanota.com", "msn.com", "inbox.com",
}

# Multi-label public suffixes we handle explicitly (offline approximation of the PSL)
_MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.tr", "co.in", "co.za",
    "com.mx", "com.ar", "com.sg", "com.my", "com.kw", "com.sa", "com.eg", "com.qa",
    "com.bh", "com.om", "co.ae", "gov.kw", "edu.kw", "net.sa", "org.sa", "co.il",
    "com.hk", "com.tw", "co.kr", "com.pk", "com.ng", "co.id", "com.ph", "com.vn",
}

# second labels under which a country registers names: "co.uk", "com.kw", "gov.sa"
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "gob", "gouv", "govt", "edu", "ac", "or", "ne", "go", "sch", "mil", "ltd", "plc", "nom"}
# country endings that anyone uses for anything
GENERIC_CC = {"co", "cc", "me", "io", "tv", "ws", "su", "tk", "ml", "ga", "cf", "gq", "pw", "to", "ly", "ai", "gg", "sh", "vc", "nu", "la", "fm", "am", "st"}
# brands whose name is also a word or a person's name: counted only next to a word of the trade
AMBIGUOUS_BRANDS = {"apple", "chase", "meta", "steam", "stripe", "slack", "zoom", "visa", "adobe", "ebay", "amex", "zain",
                    "ups", "irs", "stc", "nbk", "kfh", "dhl", "usps", "outlook"}
BRAND_WORDS = set("""secure security login signin sign log verify verification account accounts update updates support service services
    online auth portal help helpdesk team billing bill notice notification notifications alert alerts my web mail email
    payment payments pay paid id customer customers care center centre com app store refund invoice delivery deliver tracking track
    parcel package shipment shipping express card cards bank banking user access unlock confirm confirmation validation validate protect protection
    safe safety inc llc ltd official desk www net org session reset password recovery gift reward rewards prize order orders
    member membership wallet business admin administrator noreply no reply dept department office hr finance the your from via""".split())

URGENCY_TERMS: List[Tuple[str, int]] = [
    (r"\burgent(ly)?\b", 3), (r"\bimmediate(ly)?\b", 3), (r"\bwithin\s+(24|48|72)\s*h(ou)?rs?\b", 4),
    (r"\bact\s+now\b", 4), (r"\bfinal\s+(notice|warning|reminder)\b", 4),
    (r"\b(account|mailbox)\s+(will\s+be\s+)?(suspended|disabled|locked|closed|terminated|deactivated)\b", 5),
    (r"\bsuspend(ed|ion)?\b", 2), (r"\bunusual\s+(sign[- ]?in|activity|login)\b", 4),
    (r"\b(limited|restricted)\s+(access|account)\b", 3), (r"\bexpir(e|es|ed|ing|ation)\b", 2),
    (r"\bavoid\s+(suspension|termination|interruption|penalt(y|ies))\b", 4),
    (r"\b(last|final)\s+chance\b", 3), (r"\btoday\s+only\b", 2), (r"\basap\b", 2),
    (r"\bfailure\s+to\s+(comply|respond|verify)\b", 4), (r"\blegal\s+action\b", 3),
    (r"\bsecurity\s+alert\b", 3), (r"\bpayment\s+(failed|declined|overdue)\b", 3),
    (r"\bpassword\s+(expire|expires|expired|expiring)\b", 4),
]

CREDENTIAL_TERMS: List[Tuple[str, int]] = [
    (r"\bverify\s+(your\s+)?(account|identity|information|details|email)\b", 5),
    (r"\bconfirm\s+(your\s+)?(account|identity|password|details|billing)\b", 5),
    (r"\b(update|validate)\s+(your\s+)?(payment|billing|account|credentials?)\b", 5),
    (r"\b(log|sign)[- ]?in\s+(to|and)\s+(verify|confirm|restore|unlock)\b", 5),
    (r"\b(enter|provide)\s+(your\s+)?(password|pin|ssn|social\s+security|card\s+number|cvv)\b", 6),
    (r"\breset\s+your\s+password\b", 3), (r"\bclick\s+(here|below|the\s+link)\b", 3),
    (r"\bre-?activate\b", 3), (r"\bunlock\s+your\s+account\b", 4),
    (r"\b(wire|bank)\s+transfer\b", 3), (r"\bgift\s+cards?\b", 4),
    (r"\b(bitcoin|btc|crypto)\s+(wallet|payment|address)\b", 4),
    (r"\binvoice\s+(attached|overdue|due)\b", 3), (r"\brefund\b", 2),
    (r"\byou\s+have\s+(won|been\s+selected)\b", 4), (r"\bclaim\s+your\b", 3),
    (r"\bshared\s+a\s+(document|file)\s+with\s+you\b", 3), (r"\bvoicemail\b", 2),
    (r"\bdear\s+(customer|user|client|member|account\s+holder|valued)\b", 3),
]

RISKY_EXT_CRITICAL = {
    "exe", "scr", "pif", "com", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "msi", "msp", "cpl", "jar", "ps1", "psm1", "lnk", "reg", "dll", "sys",
    "application", "gadget", "msc", "inf", "scf", "url", "appx", "appref-ms", "chm",
    "elf", "sh", "run", "bin", "apk", "dmg", "pkg", "command", "app", "xll", "wiz",
}
RISKY_EXT_MACRO = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm", "sldm", "xlsb"}
RISKY_EXT_CONTAINER = {"zip", "rar", "7z", "iso", "img", "vhd", "vhdx", "cab", "ace", "arj",
                       "gz", "tgz", "bz2", "xz", "lzh", "z", "tar", "uue"}
RISKY_EXT_MEDIUM = {"html", "htm", "shtml", "xhtml", "svg", "one", "rtf", "doc", "xls", "ppt", "pdf", "xml"}
_BENIGN_LOOK_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "txt",
                    "ppt", "pptx", "csv", "mp3", "mp4", "wav", "rtf", "odt"}

# Confusable characters → Latin skeleton (subset of Unicode TR39 + ASCII tricks)
HOMOGLYPHS: Dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ս": "u", "ⅼ": "l",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "κ": "k", "ι": "i", "ε": "e",
    "ı": "i", "ł": "l", "ø": "o", "ö": "o", "ó": "o", "ò": "o", "ô": "o", "õ": "o",
    "á": "a", "à": "a", "â": "a", "ä": "a", "å": "a", "ã": "a", "é": "e", "è": "e",
    "ê": "e", "ë": "e", "í": "i", "ì": "i", "î": "i", "ï": "i", "ú": "u", "ù": "u",
    "û": "u", "ü": "u", "ç": "c", "ñ": "n", "ý": "y", "ÿ": "y", "ś": "s", "ž": "z",
    "0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b", "9": "g",
    "$": "s", "@": "a", "|": "l",
}
# Multi-char ASCII lookalikes applied after single-char map
MULTI_GLYPHS: List[Tuple[str, str]] = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"), ("nn", "m")]

ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u2061\u2062\u2063\u2064"
