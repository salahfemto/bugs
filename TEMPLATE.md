# [NN] — <Target name> (<firmware version>)

> **Scope:** <own device | publicly published | authorized engagement + reference>
> **Date:** YYYY-MM-DD

## 1. Target
- Device / project:
- Firmware version:
- Source (URL / how acquired):
- SHA-256 of raw image:

## 2. Acquisition
How the image was obtained (vendor download / update intercept / hardware dump —
chip markings, wiring, method).

## 3. Identify & unpack
- `file` output:
- `binwalk` summary (key signatures / offsets):
- Entropy observations (`binwalk -E`):
- Extraction tool & command:

## 4. Filesystem
- FS type(s):
- Boot flow (`/etc/init.d`, `rcS`):
- Notable configs / web root / CGI / service binaries:

## 5. Findings
### F1 — <short title>
- **Severity:** <info / low / medium / high / critical>
- **What:** <description>
- **Where:** <file:line / binary / offset>
- **Evidence:** <command output / screenshot path>
- **Impact:** <what an attacker gains>
- **Repro:** <steps>
- **Fix / recommendation:**

## 6. Component versions & known CVEs
| Component | Version | Known CVEs |
|-----------|---------|------------|
| BusyBox   |         |            |
| OpenSSL   |         |            |
| Dropbear  |         |            |
| Kernel    |         |            |

## 7. Disclosure
Vendor contact, timeline, status (real devices only — coordinated / responsible disclosure).

## 8. References
