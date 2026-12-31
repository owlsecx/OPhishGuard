<h1 align="center">🦉 OPhishGuard</h1>

<p align="center"><b>Phishing Email Analyzer & Header Forensics</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPhishGuard/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OPhishGuard is an offline analyzer for phishing emails. It parses raw .eml/RFC 5322 messages to reconstruct the Received chain, evaluate SPF/DKIM/DMARC authentication, inspect URLs and attachments, and detect lookalike sender domains. Attachments are never executed, opened or written.


## ✨ Features

- Raw .eml/RFC 5322, mbox and Maildir parsing with header decoding and attachment metadata (name, type, size, SHA-256)
- Received-chain reconstruction with per-hop timing and originating-IP analysis
- SPF/DKIM/DMARC and ARC verdicts with identifier-alignment checks; results the sender may have written themself are shown but not counted
- Offline lookalike detection via homoglyph, edit-distance and punycode/IDN analysis
- URL analysis for anchor/href mismatch, shorteners and IP literals
- Directory scanning, reports as text, Markdown, JSON, CSV and HTML, and a CI fail-on gate
- What could not be read or judged is said, never counted as harmless


## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPhishGuard.git
cd OPhishGuard
pip install .          # installs the `OPhishGuard` command
# or run it without installing:
python3 -m ophishguard
```

## 🚀 Usage

```bash
OPhishGuard                                  # interactive menu
OPhishGuard --eml suspicious.eml --urls --attachments
OPhishGuard --dir ./mailbox --format json -o report.json
OPhishGuard --dir ~/Maildir -o report.html   # page with every message
OPhishGuard --dir ./inbox --fail-on suspicious
OPhishGuard --check-domain paypa1.com
OPhishGuard --help

# without installing:
python3 -m ophishguard --help
```

Exit codes: 0 fine, 1 error or a message that could not be read, 2 `--fail-on` reached or wrong option.
The score is a guide built from rules, not a proof: read the signals behind it.

## 🗂️ Project layout

A Python package (`ophishguard/`): `attachments`, `auth`, `batch`, `config`, `constants`, `content`, `deps`, `domains`, `entry_point`, `export`, `headers`, `html`, `htmlkit`, `interactive`, `interrupt`, `knowledge`, `menu`, `parser`, `render`, `reputation`, `save`, `scoring`, `signals`, `ui`, `urls`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPhishGuard/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
