# Target 03 — OpenWrt 21.02.0 (TP-Link Archer C7 v2)

A **defensive component / SBOM → known-CVE exposure** assessment of a real,
publicly-published firmware release — the counterpart to the offensive
vuln-hunting in targets 01 and 02.

- **Writeup:** [03-openwrt-archer-c7-writeup.md](03-openwrt-archer-c7-writeup.md)
- **Image:** `openwrt-21.02.0-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin`
- **Source:** https://archive.openwrt.org/releases/21.02.0/targets/ath79/generic/
- **SHA-256:** `2665c3d169c276f08ecd1ea7d38f3d9bf9f32b7ecf424af89377f44889a26983` (verified against OpenWrt's published `sha256sums`)

The firmware image and the extracted filesystem are **git-ignored** — download
and verify the image from the source above to reproduce. Extraction and the
version sweep are automated by [`../../tools/fw-triage.sh`](../../tools/fw-triage.sh).
