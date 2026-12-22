<h1 align="center">🦉 OPhishGuard</h1>

<p align="center"><b>Phishing Email Analyzer & Header Forensics</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OPhishGuard is an offline analyzer for phishing emails. It parses raw .eml/RFC 5322 messages to reconstruct the Received chain, evaluate SPF/DKIM/DMARC authentication, inspect URLs and attachments, and detect lookalike sender domains. Attachments are never executed, opened or written.


## ✨ Features

- Raw .eml/RFC 5322 parsing with header decoding and attachment metadata (name, type, size, SHA-256)
- Received-chain reconstruction with per-hop timing and originating-IP analysis
- SPF/DKIM/DMARC and ARC verdicts with identifier-alignment checks
- Offline lookalike detection via homoglyph, edit-distance and punycode/IDN analysis
- URL analysis for anchor/href mismatch, shorteners and IP literals
- Directory scanning, multiple output formats and a CI fail-on gate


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
OPhishGuard --check-domain paypa1.com
OPhishGuard --help

# without installing:
python3 -m ophishguard --help
```

## 🗂️ Project layout

A Python package (`ophishguard/`): `attachments`, `auth`, `batch`, `config`, `constants`, `content`, `deps`, `domains`, `entry_point`, `export`, `headers`, `html`, `interactive`, `knowledge`, `menu`, `parser`, `render`, `reputation`, `save`, `scoring`, `signals`, `ui`, `urls`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPhishGuard/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
