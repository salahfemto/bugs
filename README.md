# Firmware Security Lab

Hands-on, documented firmware & embedded-systems security research — a public
portfolio of **defensive** security work: acquiring firmware, unpacking it,
triaging the filesystem, and mapping shipped components to known vulnerabilities,
with every finding backed by reproducible evidence.

**Author:** Mohammed Salah · [LinkedIn](https://www.linkedin.com/in/mohammed-salah-39b25875)

---

## Scope & ethics

I only analyze firmware that is one of:

1. Running on a device **I personally own**, or
2. **Publicly published** by the vendor, or
3. Work I am **explicitly authorized** to perform (bug-bounty in scope, signed engagement).

The goal is understanding and **defensive** findings, responsibly disclosed
(see **[DISCLOSURE.md](DISCLOSURE.md)**) — never redistributing cracked/modified
firmware, defeating protections on hardware I don't own, or weaponizing results
against live third-party devices. This repository **does not redistribute**
vendor firmware images or third-party source; each writeup records where to
obtain the target from its original source.

## Writeups

| #  | Target | Type | Focus | Status |
|----|--------|------|-------|--------|
| 01 | [OWASP IoTGoat](targets/iotgoat/01-iotgoat-writeup.md) (x86, OpenWrt) | Training firmware | Command injection as root, persistent backdoor, root SSH, weak MD5 creds, outdated components | ✅ |
| 02 | [DVRF](targets/dvrf/02-dvrf-writeup.md) (Linksys E1550, MIPS) | Training firmware | Stack/heap BOF, use-after-free, remote `sprintf` overflow & command injection | ✅ |
| 03 | [OpenWrt 21.02.0](targets/openwrt-archer-c7/03-openwrt-archer-c7-writeup.md) (TP-Link Archer C7 v2, MIPS) | **Real published firmware** | Component/SBOM → **known-CVE exposure** mapping (BusyBox, Dropbear, wolfSSL, hostapd/SAE), done with `fw-triage.sh` | ✅ |

## How I work

- **[METHODOLOGY.md](METHODOLOGY.md)** — the repeatable 8-step process behind
  every writeup (provenance → identify → unpack → triage → CVE mapping →
  dynamic analysis → binary RE → report).
- **[TEMPLATE.md](TEMPLATE.md)** — the report structure each writeup follows.
- **[DISCLOSURE.md](DISCLOSURE.md)** — coordinated vulnerability-disclosure policy.

## Tooling

- **[tools/fw-triage.sh](tools/fw-triage.sh)** — my own first-pass triage
  script: hashes the image, identifies and unpacks it (unblob/binwalk), then
  sweeps the root filesystem for accounts, boot scripts, network services,
  secrets, and component version strings, emitting a Markdown report ready for
  CVE cross-referencing.
- **[tools/setup.md](tools/setup.md)** — toolkit install notes and hardware
  (UART / SPI flash) reference.

```
tools/fw-triage.sh <firmware-image> [output-dir]
```

## Repository layout

```
.
├── README.md             # this file
├── METHODOLOGY.md        # analysis process
├── DISCLOSURE.md         # coordinated disclosure policy
├── TEMPLATE.md           # writeup template
├── LICENSE               # MIT (tools) + CC BY 4.0 (writeups)
├── tools/
│   ├── fw-triage.sh      # first-pass triage automation
│   └── setup.md          # toolkit / hardware notes
└── targets/
    ├── iotgoat/          # writeup 01 (+ run-qemu.sh harness)
    └── dvrf/             # writeup 02
```

Raw firmware images and extracted filesystems are intentionally **git-ignored** —
the repo ships analysis, not redistributed binaries.

## Roadmap

- **Phase 1 — Practice & document (training + published firmware):** OWASP
  IoTGoat ✅, DVRF ✅, and component-CVE teardowns of real published firmware.
  One writeup per finding class, plus reusable tooling.
- **Phase 2 — First real finding:** IoT/firmware bug-bounty & VDP programs →
  coordinated disclosure → CVE.
- **Phase 3 — Formalize:** certification (eJPT / OSCP / Practical IoT Hacking)
  + consolidated portfolio.
