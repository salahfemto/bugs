# 03 — OpenWrt 21.02.0 on TP-Link Archer C7 v2 (component-CVE exposure)

> **Scope:** Publicly published firmware — official OpenWrt release image,
> downloaded from the OpenWrt archive. No third-party device is touched; this is
> a **defensive supply-chain / patch-exposure assessment** of a real shipped
> firmware build.
> **Date:** 2026-12-13

## 0. Why this writeup is different

Writeups 01 (IoTGoat) and 02 (DVRF) hunt for *planted* vulnerabilities in
training firmware. This one does the opposite and more realistic job: take a
**real, production** firmware image that shipped on a popular consumer router and
answer the question a defender actually asks —

> *"Given exactly what this build ships, which **publicly known** CVEs is a device
> running it exposed to, and what is the remediation?"*

This is **component / SBOM exposure assessment**. Every CVE below is an
*already-public* issue from NVD / distro trackers, mapped to the precise version
string found in the image. **Nothing here is a new discovery**, and nothing is
weaponized — the value is the disciplined mapping and the remediation.

## 1. Target

- **Device / project:** TP-Link Archer C7 v2 (ath79, Qualcomm Atheros QCA955x, MIPS 24Kc) running **OpenWrt**
- **Firmware version:** OpenWrt **21.02.0**, revision `r16279-5cc0535800` (released 2021-08-31)
- **Source:** `https://archive.openwrt.org/releases/21.02.0/targets/ath79/generic/openwrt-21.02.0-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin`
- **SHA-256 of raw image:** `2665c3d169c276f08ecd1ea7d38f3d9bf9f32b7ecf424af89377f44889a26983`
  - **Verified** against OpenWrt's published `sha256sums` for the release — exact match (integrity confirmed before analysis).

## 2. Acquisition

Vendor download (the most legitimate path). OpenWrt is open source and freely
redistributes its images; this analysis studies the *published* build and does
not redistribute it (the binary is git-ignored in this repo).

## 3. Identify & unpack

```
$ file openwrt-...-archer-c7-v2-squashfs-sysupgrade.bin
firmware c700 v2 OpenWrt r16279-5cc0535800, 16252928 bytes or less,
  at 0x200 2047462 bytes, at 0x1f3fe8 3579796 bytes

$ binwalk <image>
512      0x200     LZMA compressed data (kernel), uncompressed 6458669 bytes
2047976  0x1F3FE8  SquashFS, little endian, v4.0, compression: xz,
                   inode count: 1231, block size: 262144, created 2021-08-31
```

Layout: TP-Link factory header → **LZMA kernel** → **SquashFS-xz root filesystem**.

Extraction (the Broadcom-style sasquatch dance is *not* needed here — this is a
standard squashfs4-xz that upstream `unsquashfs` reads directly):

```
$ dd if=<image> of=rootfs.squashfs bs=1 skip=2047976
$ unsquashfs -d rootfs rootfs.squashfs      # unsquashfs 4.7.5
# -> full OpenWrt tree: bin dev etc lib mnt overlay proc root sbin sys tmp usr var www
```

> Tooling note: `unblob` (installed for this lab) refuses the squashfs here with
> `ExtractorDependencyNotFoundReport` because its squashfs handler shells out to
> `sasquatch`, which does not build on this host. Plain `unsquashfs` 4.7.5 handles
> squashfs4-xz natively, so that is the path used. This gap is exactly why
> `tools/fw-triage.sh` should fall back to `unsquashfs` when `unblob` cannot
> extract a squashfs (tracked as a tool improvement).

## 4. Filesystem

- **FS type:** SquashFS 4.0 (xz), 1231 inodes.
- **Release marker** (`etc/openwrt_release`): `OpenWrt 21.02.0 r16279-5cc0535800`,
  `DISTRIB_TARGET='ath79/generic'`, `DISTRIB_ARCH='mips_24kc'`.
- **Kernel:** `5.4.143` (`lib/modules/5.4.143/`).
- **Boot flow** (`etc/rc.d/S*`): `dnsmasq`, `dropbear`, `firewall`, `wpad`,
  `odhcpd`, `uhttpd`, `sysntpd`, … — a normal OpenWrt service set.
- **Web root** (`www/`): `index.html`, `cgi-bin/`, `luci-static/` → **LuCI** web
  UI served by **uhttpd** over HTTPS (`uhttpd` cert `/etc/uhttpd.crt`, EC key).
- **Package manifest:** `usr/lib/opkg/status` — the authoritative SBOM used below.

### Default security posture (factory state — *by design*, not a defect)

| Setting | Value in image | Note |
|---|---|---|
| `etc/shadow` root | `root::0:...` (empty) | Factory default: no root password until the user sets one on first login. Dropbear refuses password logins to an empty-password account, and LuCI forces a password prompt. |
| `etc/config/dropbear` | `PasswordAuth on`, `RootPasswordAuth on`, port 22 | SSH enabled, but reachable on **LAN only** (see firewall). |
| `etc/config/firewall` | `lan` input **ACCEPT**, `wan` input **REJECT**, `wan` forward REJECT | Management plane (SSH/LuCI) is **not exposed to the WAN** out of the box — correct hardening. |

These are documented so the CVE table below is read in context: the exposure is
**local-network / on-path**, not "internet-facing root by default."

## 5. Findings

The "finding" here is the exposure mapping in §6. Two framing notes:

### F1 — Firmware release is end-of-life / superseded
- **Severity:** medium (meta)
- **What:** 21.02.0 (Aug 2021) is an old point release of a branch that has since
  reached end-of-life (21.02 EOL; current stable series are 23.05 / 24.10). Every
  CVE in §6 was fixed in later 21.02.x point releases or in a newer branch.
- **Impact:** A device left on 21.02.0 accumulates all post-2021 component CVEs.
- **Fix:** `sysupgrade` to the latest supported OpenWrt release for the device.

### F2 — WPA3/SAE side-channel exposure in the shipped Wi-Fi daemon
- **Severity:** high *(if WPA3-SAE is enabled)*
- **What:** `usr/sbin/wpad` is the `wpad-basic-wolfssl` 2020-06-08 snapshot (2.9
  branch) and contains SAE support (`sae_password`, `sae_pwe` strings present).
  The 2.9 SAE implementation is vulnerable to **CVE-2022-23303** (cache-based
  side channel in SAE, CVSS 9.8), fixed in hostapd/wpa_supplicant 2.10.
- **Where:** `usr/sbin/wpad` (SAE code path).
- **Evidence:** `strings usr/sbin/wpad | grep -i sae` → `sae_password`, `sae_pwe`,
  `SAE: Could not find PT for group %u`.
- **Impact:** An on-path attacker near the AP can mount a side-channel attack to
  recover the SAE password element when WPA3-SAE is in use.
- **Repro / applicability:** Only exploitable when WPA3-SAE is actually
  configured. The companion EAP-pwd issue **CVE-2022-23304** requires EAP-pwd,
  which the *basic* wpad variant does **not** compile in — so 23304 is **not**
  applicable to this image (honest scoping).
- **Fix:** Upgrade OpenWrt (pulls wpad ≥ 2.10), or apply the four upstream 2.9
  backport commits and rebuild.

## 6. Component versions & known CVEs

Versions are read directly from `usr/lib/opkg/status`. "Applies?" reflects
whether the shipped version falls inside the published affected range.

| Component | Version shipped | Known public CVE(s) | Applies? | Fixed in |
|-----------|-----------------|---------------------|----------|----------|
| **BusyBox** | 1.33.1 | CVE-2021-42373 … CVE-2021-42386 (batch: OOB read in `unlzma`, attacker-controlled free in `hush`, awk/other applet bugs) | **Yes** — 1.33.1 is < 1.34 (Arch explicitly lists 1.33.1 affected) | 1.34.0 / 1.34.1 |
| **Dropbear** | 2020.81 | CVE-2021-36369 (auth not rigorous → MITM downgrade scenario) | **Yes** — affects "through 2020.81" | 2022.82 |
| **wolfSSL** (`libustream-wolfssl`, used by uhttpd/LuCI TLS) | 4.7.0-stable | CVE-2022-25640 (TLS 1.3 server mutual-auth bypass, CVSS 7.5) | **Yes** — all < 5.2.0 (OSV lists v4.7.0-stable) | 5.2.0 |
| | | CVE-2022-25638 (TLS 1.3 cert-validation bypass via sigalgo mismatch) | **Uncertain** — some trackers list ≥4.7.1; verify against the fixing commit for 4.7.0 | 5.2.0 |
| **hostapd/wpa** (`wpad-basic-wolfssl`) | 2.9 (2020-06-08 snapshot) | CVE-2022-23303 (SAE side channel, 9.8) | **Yes** if SAE/WPA3 enabled (SAE compiled in — see F2) | 2.10 |
| | | CVE-2022-23304 (EAP-pwd side channel) | **No** — EAP-pwd not built into the *basic* variant | 2.10 |
| **Linux kernel** | 5.4.143 | LTS branch; numerous CVEs fixed in later 5.4.y after Aug 2021 | **Exposure grows over time** — frozen at 5.4.143 | track 5.4.y / newer OpenWrt |
| **dnsmasq** | 2.85 | DNSpooq (CVE-2020-2568x) already fixed in 2.83; the 2021 heap-overflow batch (CVE-2021-45951…45957) was reported against **2.86** | **Largely no** — 2.85 predates the 2.86-tagged batch and post-dates DNSpooq | — (relatively clean for its era) |
| **ppp** | 2.4.8 | CVE-2020-8597 (rp-pppoe EAP buffer overflow) | **No** — 2.4.8 is the release that **fixed** it | n/a (already fixed) |

**Reading the table:** the highest-value items are **CVE-2022-23303** (Wi-Fi, if
WPA3 is on) and the **BusyBox 1.34 batch**; the TLS-stack items
(wolfSSL 4.7.0) matter for the LuCI HTTPS surface. dnsmasq and ppp are called out
specifically as **not** meaningfully exposed — resisting the temptation to pad the
list is part of doing this honestly.

## 7. Disclosure

Not applicable — these are **already-public** CVEs in upstream components, and no
new vulnerability was discovered. No vendor coordination is required. The single
actionable recommendation is operational: **keep OpenWrt updated** (a device on
21.02.0 today should `sysupgrade` to a current supported release, which clears
every "Applies? Yes" row above).

## 8. References

- OpenWrt 21.02.0 release / archive — https://archive.openwrt.org/releases/21.02.0/
- BusyBox 1.34 CVE batch — Arch AVG-2561; Fedora 1.34.1 update (CVE-2021-42373…42386)
- Dropbear CVE-2021-36369 — NVD; OSV (affected through 2020.81; fixed 2022.82)
- wolfSSL CVE-2022-25640 / CVE-2022-25638 — NVD; OSV (fixed 5.2.0)
- hostapd/wpa_supplicant CVE-2022-23303 / CVE-2022-23304 — NVD; w1.fi/security/2022-1 (fixed 2.10)
- dnsmasq advisories — Gentoo bug 830367 (2.86 batch); DNSpooq fixed in 2.83
- ppp CVE-2020-8597 — fixed in ppp 2.4.8

---

*Reproduce:* download the image from the URL in §1, verify the SHA-256 against
OpenWrt's published `sha256sums`, carve + `unsquashfs` as in §3, then read
`usr/lib/opkg/status` and cross-reference each version against NVD. The repo's
`tools/fw-triage.sh` automates the extraction + version sweep.
