#!/usr/bin/env bash
#
# fw-triage.sh — first-pass triage for a firmware image.
#
# Automates steps 0–4 of METHODOLOGY.md: provenance hash, identify, unpack,
# and a high-signal filesystem sweep (accounts, boot scripts, secrets,
# component version strings). Read-only with respect to the input image;
# all output goes to a results directory you choose.
#
# Usage:
#   tools/fw-triage.sh <firmware-image> [output-dir]
#
# Example:
#   tools/fw-triage.sh ~/fw/router.bin ./triage-out
#
# Requires: file, binwalk, strings, grep, sha256 (shasum/sha256sum).
# Optional: unblob (better extraction), unsquashfs/sasquatch/jefferson.
#
# Defensive tool for firmware you own, vendor-published images, or authorized
# research only — see ../DISCLOSURE.md. MIT licensed (../LICENSE).

set -euo pipefail

# ----------------------------------------------------------------------------
# args & helpers
# ----------------------------------------------------------------------------
if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  grep '^#' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

IMG="$1"
OUT="${2:-triage-$(basename "$IMG").out}"

[[ -f "$IMG" ]] || { echo "error: no such file: $IMG" >&2; exit 1; }

mkdir -p "$OUT"
REPORT="$OUT/report.md"

# sha256 wrapper (macOS vs Linux)
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

section() { printf '\n## %s\n\n' "$1" >>"$REPORT"; }
note()    { printf '%s\n' "$1" >>"$REPORT"; }
code()    { printf '```\n%s\n```\n' "$1" >>"$REPORT"; }

# ----------------------------------------------------------------------------
# 0. provenance
# ----------------------------------------------------------------------------
{
  echo "# Firmware triage report"
  echo
  echo "- **Image:** \`$(basename "$IMG")\`"
  echo "- **Size:** $(wc -c <"$IMG" | tr -d ' ') bytes"
  echo "- **SHA-256:** \`$(sha256 "$IMG")\`"
  echo "- **Generated:** $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} >"$REPORT"

echo "[*] image:   $IMG"
echo "[*] output:  $OUT"
echo "[*] sha256:  $(sha256 "$IMG")"

# ----------------------------------------------------------------------------
# 1. identify
# ----------------------------------------------------------------------------
section "1. Identify"
code "$(file "$IMG")"
echo "[*] binwalk signature scan..."
if binwalk "$IMG" >"$OUT/binwalk.txt" 2>/dev/null; then
  note "binwalk signatures (first 60 lines) — full output in \`binwalk.txt\`:"
  code "$(head -60 "$OUT/binwalk.txt")"
fi

# ----------------------------------------------------------------------------
# 2. unpack  (prefer unblob; fall back to binwalk -e)
# ----------------------------------------------------------------------------
section "2. Unpack"
EXDIR="$OUT/extracted"
mkdir -p "$EXDIR"

# detect a plausible Linux root filesystem (has etc/ plus bin/ or sbin/)
find_rootfs() {
  local d
  while IFS= read -r d; do
    if [[ -d "$d/bin" || -d "$d/sbin" ]]; then printf '%s' "$d"; return 0; fi
  done < <(find "$EXDIR" -type d -name etc 2>/dev/null | sed 's#/etc$##' | sort)
  return 1
}

if command -v unblob >/dev/null 2>&1; then
  echo "[*] extracting with unblob..."
  note "Extractor: unblob"
  unblob -e "$EXDIR" "$IMG" >/dev/null 2>&1 || note "(unblob returned non-zero; partial extraction kept)"
else
  echo "[*] extracting with binwalk -e..."
  note "Extractor: binwalk -e (install unblob for more formats)"
  binwalk -e -C "$EXDIR" "$IMG" >/dev/null 2>&1 || note "(extraction returned non-zero)"
fi

ROOTFS="$(find_rootfs || true)"

# Fallback: a standard SquashFS that unblob/binwalk couldn't hand off (its
# handler often needs sasquatch even for squashfs4-xz). unsquashfs reads those
# natively, so carve the squashfs at the offset binwalk reports and unpack it.
if [[ -z "$ROOTFS" ]] && command -v unsquashfs >/dev/null 2>&1; then
  off="$(awk 'tolower($0) ~ /squashfs/ && $1 ~ /^[0-9]+$/ {print $1; exit}' "$OUT/binwalk.txt" 2>/dev/null)"
  if [[ -n "${off:-}" ]]; then
    echo "[*] fallback: carving SquashFS at offset $off and running unsquashfs..."
    note "Fallback extractor: dd + unsquashfs (SquashFS at offset $off)"
    tail -c "+$((off + 1))" "$IMG" > "$EXDIR/_carved.squashfs" 2>/dev/null || true
    unsquashfs -f -d "$EXDIR/squashfs-root" "$EXDIR/_carved.squashfs" >/dev/null 2>&1 || \
      note "(unsquashfs failed — vendor compressor? try sasquatch)"
    ROOTFS="$(find_rootfs || true)"
  fi
fi

if [[ -z "$ROOTFS" ]]; then
  note "No Linux-style root filesystem auto-detected under \`extracted/\`."
  note "If the image uses a vendor SquashFS (e.g. Broadcom LZMA \`shsq\`), extract"
  note "it manually with \`sasquatch\` and re-run the sweep on that tree. If it is a"
  note "whole-disk image (MBR + ext/UBI partitions), mount or carve the partition"
  note "first, then point this script at the mounted root."
  echo "[!] no rootfs auto-detected — see report"
  echo "[*] report: $REPORT"
  exit 0
fi
note "Detected root filesystem: \`${ROOTFS#$OUT/}\`"
echo "[*] rootfs:  $ROOTFS"

# ----------------------------------------------------------------------------
# 3-4. high-signal filesystem sweep
# ----------------------------------------------------------------------------
section "3. Accounts & password hashes"
for f in etc/passwd etc/shadow; do
  if [[ -f "$ROOTFS/$f" ]]; then
    note "**$f**"; code "$(cat "$ROOTFS/$f")"
  fi
done

section "4. Boot & startup (what runs at power-on)"
for f in etc/rc.local etc/inittab; do
  [[ -f "$ROOTFS/$f" ]] && { note "**$f**"; code "$(cat "$ROOTFS/$f")"; }
done
if [[ -d "$ROOTFS/etc/init.d" ]]; then
  note "**etc/init.d/** entries:"
  code "$(ls -1 "$ROOTFS/etc/init.d" 2>/dev/null)"
fi

section "5. Network services (SSH / web / telnet / UPnP)"
for f in etc/config/dropbear etc/dropbear etc/config/uhttpd etc/config/upnpd \
         etc/ssh/sshd_config etc/lighttpd/lighttpd.conf; do
  [[ -f "$ROOTFS/$f" ]] && { note "**$f**"; code "$(cat "$ROOTFS/$f")"; }
done

section "6. Secrets & keys (grep sweep)"
{
  echo "[*] private keys / certs:"
  grep -RIl -e 'BEGIN .*PRIVATE KEY' -e 'BEGIN CERTIFICATE' "$ROOTFS" 2>/dev/null | sed "s#$ROOTFS#.#" || true
  echo
  echo "[*] credential-ish strings (api key / password / secret / token):"
  grep -RInE '(api[_-]?key|passwd|password|secret|token|BEGIN [A-Z ]*PRIVATE)' \
    "$ROOTFS/etc" 2>/dev/null | sed "s#$ROOTFS#.#" | head -40 || true
} >"$OUT/secrets.txt" 2>/dev/null || true
note "Full grep in \`secrets.txt\`. Preview:"
code "$(head -40 "$OUT/secrets.txt" 2>/dev/null)"

section "7. Component versions (for CVE cross-reference)"
VERS="$OUT/versions.txt"
: >"$VERS"
for comp in busybox dropbear dnsmasq openssl mbedtls lighttpd uhttpd hostapd \
            wpa_supplicant curl wget; do
  while IFS= read -r bin; do
    [[ -f "$bin" ]] || continue
    v="$(strings -a "$bin" 2>/dev/null | grep -iE "$comp[ _/-]?v?[0-9]+\.[0-9]+" | head -1 || true)"
    [[ -n "$v" ]] && echo "$comp: $v  (<-- ${bin#$ROOTFS})" >>"$VERS"
  done < <(find "$ROOTFS" -type f -iname "*$comp*" 2>/dev/null)
done
# kernel banner if present
find "$ROOTFS" -maxdepth 2 -type f \( -name 'version' -o -name 'banner' \) 2>/dev/null \
  | while read -r b; do echo "banner($b): $(head -1 "$b")" >>"$VERS"; done
note "Version strings found (cross-reference against NVD) — full in \`versions.txt\`:"
code "$(sort -u "$VERS" 2>/dev/null | head -40)"

echo
echo "[*] done. report: $REPORT"
echo "[*] next: map the versions in versions.txt to published CVEs (see METHODOLOGY.md step 5)"
