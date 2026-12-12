# 01 — OWASP IoTGoat

OWASP IoTGoat is a **deliberately insecure** firmware image based on OpenWrt, built
to teach IoT / firmware security. 100% legal to analyze — it exists for exactly this.

- Project: https://github.com/OWASP/IoTGoat
- Why first: OpenWrt + SquashFS layout with many intentional, well-documented
  weaknesses — perfect to practice the full workflow end to end.

## Objectives (what we document)
1. **Identify & unpack** — `file`, `binwalk`, extract the SquashFS root filesystem.
2. **Hardcoded secrets** — `/etc/passwd`, `/etc/shadow`, embedded creds, keys, tokens.
3. **Weak configs** — services started at boot, exposed CGI, default credentials.
4. **Vulnerable components** — BusyBox / Dropbear / OpenSSL versions → known CVEs.
5. **(Later) Emulate** — run the web UI with QEMU / FirmAE and test dynamically.

## Workflow
Follow `../../TEMPLATE.md`. Record the SHA-256 of the raw image first; work on a copy.

## Files
- `firmware/`  — downloaded image (gitignored; never commit binaries)
- `extracted/` — unpacked filesystem (gitignored)
- `01-iotgoat-writeup.md` — the writeup (copied from TEMPLATE.md)
