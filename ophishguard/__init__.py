

#!/usr/bin/env python3
# ============================================================
#           OPhishGuard — Phishing Email Analyzer
#     Parse | Headers | Received | SPF/DKIM/DMARC | URLs
#      Lookalikes | Content | Attachments | Score | Export
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Raw .eml / RFC 5322 parser (stdlib `email`) with
#          header decoding, text/html body extraction and
#          attachment metadata (name, type, size, SHA-256).
#          Attachments are NEVER executed, opened or written.
#   [NEW]  Header forensics — Received chain reconstruction,
#          per-hop timing, originating IP, private/bogon hops,
#          Return-Path / Reply-To / Sender mismatch, Message-ID
#          sanity, Date anomalies (future, stale, bad TZ)
#   [NEW]  Authentication — Authentication-Results, Received-SPF,
#          DKIM-Signature, ARC-* parsing; SPF/DKIM/DMARC verdicts
#          and identifier alignment (relaxed) checks
#   [NEW]  Offline sender reputation — homoglyph skeletons,
#          edit-distance brand lookalikes, punycode / IDN and
#          mixed-script detection, display-name brand spoofing
#   [NEW]  URL analysis — anchor-text vs href mismatch, shorteners,
#          IP literals, userinfo '@', punycode, deep subdomains,
#          suspicious TLDs, data:/javascript: URIs, odd ports.
#          No network access, ever, unless you explicitly ask.
#   [NEW]  Content heuristics — urgency & credential-harvest
#          language, hidden text, mixed charsets, base64 blobs,
#          external form posts, risky / double-extension files
#   [NEW]  Weighted 0–100 phishing score + verdict with
#          per-signal explanation
#   [NEW]  Export TXT / MD / JSON / CSV, save chooser, clipboard
#   [NEW]  Batch directory scan + full CLI (--eml, --dir, --fail-on)
# ============================================================

from .entry_point import main
