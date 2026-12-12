# 02 — DVRF (Damn Vulnerable Router Firmware)

Praetorian's **Damn Vulnerable Router Firmware** — a deliberately vulnerable firmware
image for the **Linksys E1550** (MIPS), built to teach embedded exploitation. 100%
legal to analyze.

- Project: https://github.com/praetorian-inc/DVRF
- Image: `DVRF_v03.bin` (~7.4 MB)
- **Why second:** contrast with exercise 01 (IoTGoat) — different CPU architecture
  (**MIPS**, big-endian), a real vendor-style `.bin` (U-Boot + kernel + SquashFS),
  and a focus on **binary analysis / exploitation** of the bundled challenge binaries.

## Objectives (what we document)
1. **Identify & unpack** — `binwalk` the `.bin`; note U-Boot header, kernel, SquashFS,
   CPU arch and endianness.
2. **Extract rootfs** — SquashFS.
3. **Triage** — `passwd`/`shadow`, boot/init, web server (httpd/CGI), configs.
4. **Binary analysis** — the `/pwnable/` challenge binaries: `file`, `strings`, then
   Ghidra; find unsafe calls (`strcpy`/`gets`/`sprintf`/`system`) and trace
   input → dangerous sink.
5. **Components & CVEs** — BusyBox / httpd / libc versions.

## Workflow
Follow `../../TEMPLATE.md`. Record the SHA-256 of the raw image first; work on a copy.
Dynamic emulation (MIPS) needs qemu + FirmAE — deferred (no qemu on this host).

## Files
- `firmware/`  — downloaded image (gitignored)
- `extracted/` — unpacked filesystem (gitignored)
- `02-dvrf-writeup.md` — the writeup
