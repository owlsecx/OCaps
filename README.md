<h1 align="center">🦉 OCaps</h1>

<p align="center"><b>Linux Capabilities Auditor</b><br/>
process &amp; file capabilities · setcap/SUID scan · decode &amp; compare · least-privilege recommendations</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OHarden-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OHarden"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCaps/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems you own or are authorised to assess. OCaps is read-only and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCaps is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCaps audits Linux capabilities end to end: the capabilities of a running
process (or this one), the file capabilities in a binary's VFS
`security.capability` xattr, and a filesystem scan for setcap/SUID binaries. It
decodes and compares capability sets, explains what each capability grants, and
recommends the minimal set for a given workload with ready-to-use `setcap`,
Docker and systemd snippets.

---

## 💭 Why I built this

Capabilities were supposed to replace setuid-root, but in practice binaries get
`cap_sys_admin` ("the new root") because nobody knows the minimal set. Auditing
them means juggling `getpcaps`, `getcap`, raw xattr decoding and a mental model
of what each bit allows. I wanted one tool that enumerates process and file
capabilities, scans for the dangerous ones, and — the useful part — tells me the
least-privilege set for a workload with the exact `setcap`/Docker/systemd line to
apply. Read-only, no surprises. That is OCaps.

---

## ✨ Features

- **Process capabilities** — audit any PID or this process
- **File capabilities** — decode a binary's `security.capability` xattr
- **Filesystem scan** for file-cap and setuid binaries (with grading)
- **Decode** a hex mask or capability names; **compare** two sets
- **Explain** any capability; a full capability **encyclopedia** (`--list`)
- **Recommend** a minimal set per workload + `setcap` / Docker / systemd snippets
- Reports: TXT / JSON / Markdown / CSV / SARIF; interactive menu + CLI
- `--scan` / `--pid` exit `3` on HIGH/CRITICAL (CI-friendly)

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCaps` from the
[v1.0 release](https://github.com/owlsecx/OCaps/releases/tag/v1.0):

```bash
chmod +x OCaps
./OCaps
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCaps.git
cd OCaps
go build -o OCaps .
./OCaps
```

---

## 🚀 Usage

```bash
OCaps                                      # interactive menu
OCaps --scan / --json                      # scan for file-cap / setuid binaries
OCaps --pid 1
OCaps --file /usr/bin/ping
OCaps --decode 0x00000000000003ff
OCaps --recommend web-server
OCaps --explain cap_sys_admin
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
app.go
banner.go
cap_set.go
cli.go
compare.go
config.go
doc.go
filecaps.go
format.go
help.go
input.go
main.go
modules.go
proccaps.go
recommend.go
scan.go
settings.go
ui.go
```

---

## 🔍 Transparency

OCaps is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCaps/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
