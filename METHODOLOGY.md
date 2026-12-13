# Methodology

A repeatable process I follow for every firmware target in this repository. It
mirrors the standard embedded-security workflow and keeps findings reproducible
and evidence-backed. Each writeup follows [TEMPLATE.md](TEMPLATE.md), which is
the reporting side of this process.

## 0. Record provenance

- Capture the exact **source URL**, filename, and vendor/version.
- Compute and record a **SHA-256** of the untouched image *before* any analysis.
- Work only on copies. Keep raw images and extracted trees out of version
  control (see `.gitignore`) — the repo ships analysis, not redistributed
  binaries.

## 1. Identify

- `file <image>` and `binwalk <image>` to recognize the container, bootloader,
  kernel and filesystem signatures.
- `binwalk -E <image>` for an **entropy** profile: a flat, high-entropy region
  usually means encryption or compression — which one matters for step 2.

## 2. Unpack

- `binwalk -e` / **unblob** for recursive extraction.
- When a vendor container hides offsets, `dd` them out using the offsets binwalk
  reports.
- Note the **layout** (e.g. U-Boot/TRX header → compressed kernel → packed root
  filesystem) — it tells you where the interesting bytes are.

## 3. Handle non-standard / encrypted blobs

- Identify the filesystem magic and compressor. Standard SquashFS →
  `unsquashfs`; vendor LZMA SquashFS (e.g. Broadcom `shsq`/`sqsh` variants) →
  `sasquatch`; JFFS2 → `jefferson`; UBIFS → `ubireader`.
- For encrypted update images, prefer the **least-invasive, most-legitimate**
  path: dump flash *after* the device decrypts, or recover a static key from an
  earlier unencrypted release — never to redistribute or to break protections on
  hardware I do not own.

## 4. Triage the filesystem

Priorities, highest-signal first:

- `etc/passwd`, `etc/shadow` — accounts and (weak) password hashes.
- `etc/init.d/`, `rc.local`, `rcS` — **what starts at boot** (backdoors,
  unexpected listeners).
- Service configs — SSH/Dropbear, web server, Telnet, UPnP.
- Web root (`www/`, `cgi-bin/`) — admin panel and CGI binaries (classic
  injection surface).
- Secrets — `grep -R` for `BEGIN PRIVATE KEY`, API keys, tokens, hardcoded
  credentials.
- **Version strings** of BusyBox, Dropbear, OpenSSL/mbedTLS, dnsmasq and the
  kernel → cross-reference against public CVE databases.

My helper `tools/fw-triage.sh` automates this first pass.

## 5. Component → CVE exposure

- Extract version strings from binaries (`strings`, package manifests,
  `opkg`/`dpkg` lists).
- Map each component+version to **published** CVEs (NVD, vendor advisories).
- Record the CVE ID, affected version range, and whether the shipped version
  falls inside it. This is *exposure assessment of known issues* — clearly
  distinguished from any new discovery.

## 6. Dynamic analysis (when feasible)

- **QEMU** user-mode for single binaries; system-mode or **FirmAE/Firmadyne**
  for whole-image emulation to reach the web UI and live services.
- Confirm statically-suspected issues at runtime in an isolated lab network.

## 7. Static binary analysis & bug hunting

- Load CGI/service binaries in **Ghidra**; trace untrusted input (HTTP params,
  NVRAM, UPnP, serial) to dangerous sinks (`system`, `popen`, `strcpy`,
  `sprintf`, format strings, missing auth checks).
- **Diff** two firmware versions (BinDiff/Diaphora) to locate silently patched
  vulnerabilities.

## 8. Report

Document target + version + hash, acquisition, extraction method, each finding
with evidence and reproduction, component/CVE table, and — for real products —
the coordinated-disclosure status (see [DISCLOSURE.md](DISCLOSURE.md)).

---

### Toolkit

`binwalk`, `unblob`, `firmware-mod-kit`, `unsquashfs`, `sasquatch`, `jefferson`,
`ubi_reader`, `flashrom`, `QEMU`, `FirmAE`/`Firmadyne`, `Ghidra`,
`strings`/`grep`, `john`/`hashcat`, `mitmproxy`. Install notes in
[tools/setup.md](tools/setup.md).
