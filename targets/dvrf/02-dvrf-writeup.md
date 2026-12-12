# 02 — DVRF (Damn Vulnerable Router Firmware), Linksys E1550 / MIPS

> **Scope:** publicly published training firmware — Praetorian DVRF (`DVRF_v03.bin`),
> deliberately vulnerable, authored by b1ack0wl for teaching embedded exploitation.
> **Date:** 2026-12-13

## 1. Target
- **Project:** https://github.com/praetorian-inc/DVRF
- **Image:** `DVRF_v03.bin` (7,754,752 bytes)
- **Device:** Linksys E1550, **MIPS** (big-endian), Broadcom SoC
- **SHA-256:** `1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046`

## 2. Acquisition
Downloaded the firmware and the challenge sources from the project repo; recorded the
hash; worked on a copy.

## 3. Identify & unpack
```sh
file DVRF_v03.bin          # data (vendor-wrapped)
binwalk DVRF_v03.bin       # TRX firmware image at 0x20, 2 partitions
binwalk -e DVRF_v03.bin
```
- 32-byte vendor prefix, then a **TRX** container (`HDR0`) at `0x20` with 2 partitions:
  - `partition_0` — **gzip** "piggy" → the Linux **kernel** (~3.87 MB uncompressed).
  - `partition_1` — **SquashFS v3.0**, little-endian, magic `shsq`, block 64 KiB,
    447 inodes, image 6,099,215 bytes.

### Extraction limitation (honest note)
`partition_1` is the **Broadcom LZMA SquashFS** variant (non-standard magic /
compression). Standard `unsquashfs` rejects it (`Can't find a valid SQUASHFS
superblock`) and binwalk needs **`sasquatch`**, which is not installed and does not
build cleanly on this Intel macOS 15 (Homebrew Tier-3) host. Full rootfs extraction is
therefore **deferred** to a host with `sasquatch`/`FirmAE`. The analysis below instead
targets the challenge programs' **source**, published in the same repo
(`Pwnable Source/`) — which gives a precise, line-level view of each bug.

## 4. Vulnerability analysis (challenge programs, MIPS)

### F1 — stack_bof_01: unbounded `strcpy` stack overflow → ret2win (Critical)
`char buf[200]` filled by `strcpy(buf, argv[1])` with no bounds check: an argv longer
than 200 bytes overflows the stack frame and overwrites the saved return address (`$ra`
on MIPS). A bundled `dat_shell()` runs `system("/bin/sh -c")`, so exploitation is a
classic **ret2win** — overwrite `$ra` with `dat_shell`'s address.

### F2 — stack_bof_02: `strcpy` overflow requiring shellcode (Critical)
`char buf[500]`, same unchecked `strcpy(buf, argv[1])`, but **no** win function → the
intended path is to inject **MIPS shellcode** into the buffer and redirect `$ra` to it.
On these old MIPS targets this also exercises cache-incoherency handling (flush I/D
cache) and delay-slot-safe shellcode.

### F3 — heap_overflow_01: heap buffer overflow (High)
Two 100-byte chunks: `heap_of = malloc(100); heap_of2 = malloc(100);` then
`strcpy(heap_of, argv[1])` overflows chunk 1 into chunk 2's **heap metadata**. The
following `free(heap_of2)` then operates on attacker-corrupted metadata (classic
dlmalloc unlink-style primitive). A `dat_shell()` win function is present.

### F4 — uaf_01: use-after-free / free-list reuse (High)
`heap_of = malloc(17)` → `free(heap_of)` → `heap_of2 = malloc(strlen(argv[1]))`. When
the requested size fits the just-freed chunk, the allocator hands back the **same
pointer** (`heap_of2 == heap_of`); the program then uses `heap_of` after free. Teaches
the free-list reuse primitive underpinning UAF exploitation.

### F5 — socket_bof: REMOTE stack overflow via `sprintf` (Critical)
Network service (binds `atoi(argv[1])`, accepts a connection, `read(comm_fd, str, 500)`
into `char str[500]`). The bug is the response:
`sprintf(endstr, "nom nom nom, you sent me %s", str)` with **`char endstr[50]`** — up to
~500 remote-controlled bytes formatted into a 50-byte stack buffer = **remote,
unauthenticated stack overflow**.

### F6 — socket_cmd: REMOTE OS command injection (Critical)
Network service reads up to 200 bytes, then:
`snprintf(endstr, sizeof(endstr), "echo %s", str); system(endstr);` — remote input is
concatenated into a shell command, so `str = "; /bin/sh ..."` (or `` `...` ``) yields
**remote, unauthenticated command execution**. (`snprintf` caps the command at 100
bytes, limiting payload length, not the injection itself.)

## 5. Root-cause summary
| ID | Program | Class | Unsafe sink | Reach |
|----|---------|-------|-------------|-------|
| F1 | stack_bof_01 | Stack BOF | `strcpy` | local (argv) |
| F2 | stack_bof_02 | Stack BOF | `strcpy` | local (argv) |
| F3 | heap_overflow_01 | Heap overflow | `strcpy` | local (argv) |
| F4 | uaf_01 | Use-after-free | free + reuse | local (argv) |
| F5 | socket_bof | Stack BOF | `sprintf` | **remote** |
| F6 | socket_cmd | Command injection | `system` | **remote** |

**Fixes:** bounded copies (`strlcpy`/`snprintf` with correct sizes), never pass input
to `system` (use `execve` + arg array / allow-list), compiler/OS hardening
(stack canaries, ASLR, NX — largely absent on these old MIPS builds).

## 6. MIPS exploitation notes
- Return address is `$ra` (saved to stack in the function prologue), not an x86-style
  saved EIP; stack overflows overwrite it there.
- **Branch delay slots** and **separate I/D caches** mean shellcode must flush caches
  and account for the instruction after a jump — DVRF is built to teach exactly this.
- Dynamic bring-up uses the bundled MIPS `gdbserver` + cross `gdb` (in the repo) under
  QEMU/FirmAE — deferred here (no qemu on this host; see exercise 01 note).

## 7. Disclosure
Not applicable — DVRF is intentionally vulnerable training firmware; all issues are by
design. No third party affected.

## 8. References
- DVRF project (b1ack0wl / Praetorian): https://github.com/praetorian-inc/DVRF
