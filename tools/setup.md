# Toolkit setup (macOS)

## Already present
`git`, `strings`, `file`, `python3`, `brew`

## Core tools
```sh
brew install binwalk squashfs dtc
```
- **binwalk** — identify & unpack firmware images
- **squashfs** — `unsquashfs` / `mksquashfs` for SquashFS root filesystems
- **dtc** — device tree compile / decompile

## Emulation & flashing (later phases)
```sh
brew install qemu          # emulate ARM/MIPS firmware
brew install flashrom      # read/write SPI flash (CH341A, FT2232, ...)
```

## Python extractors (optional, as needed)
```sh
pipx install unblob        # modern recursive extractor
pipx install jefferson     # JFFS2
pip3 install ubi_reader    # UBIFS
```

## Hardware (own-device dumps, later)
- USB-TTL UART adapter (CP2102 / FT232) + `picocom`/`screen`
- SOIC-8 test clip + CH341A SPI programmer
- Logic analyzer + PulseView/sigrok
- **Level shifter** — many flash chips are 1.8 V; a 3.3 V programmer can fry them
- Multimeter (identify pinout / voltage before wiring)

## Safety rules
1. Read any dump twice, compare `sha256sum` — mismatch = bad connection.
2. Keep a golden backup before writing anything.
3. Verify chip voltage (1.8 V vs 3.3 V) before connecting.
