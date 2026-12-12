# Firmware Security Lab

Hands-on, documented firmware & embedded-systems security research — a public portfolio of **defensive** security work.

**Author:** Mohammed Salah · [LinkedIn](https://www.linkedin.com/in/mohammed-salah-39b25875)

## Scope & ethics

I only analyze firmware that is one of:

1. Running on a device **I personally own**, or
2. **Publicly published** by the vendor, or
3. Work I am **explicitly authorized** to perform (bug-bounty in scope, signed engagement).

The goal is understanding and **defensive** findings, responsibly disclosed — never
redistributing cracked/modified firmware, defeating protections on hardware I don't
own, or weaponizing results against live third-party devices.

## Writeups

| #  | Target        | Type                      | Focus                                   | Status         |
|----|---------------|---------------------------|-----------------------------------------|----------------|
| 01 | OWASP IoTGoat | Training firmware (legal) | Cmd injection (root), backdoor, weak creds, old CVEs | ✅ [writeup](targets/iotgoat/01-iotgoat-writeup.md) |
| 02 | DVRF (Linksys E1550, MIPS) | Training firmware (legal) | Stack/heap BOF, UAF, remote BOF & command injection | ✅ [writeup](targets/dvrf/02-dvrf-writeup.md) |

## Roadmap

- **Phase 1 — Practice & document (training firmware):** OWASP IoTGoat, DVRF, own
  devices + OpenWrt. One writeup per finding class.
- **Phase 2 — First real finding:** IoT/firmware bug-bounty & VDP programs →
  responsible disclosure → CVE.
- **Phase 3 — Formalize:** certification (eJPT / OSCP / Practical IoT Hacking) +
  consolidated portfolio.

## Toolkit

See [tools/setup.md](tools/setup.md).
