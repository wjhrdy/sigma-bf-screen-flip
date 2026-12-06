# SIGMA BF Hardware Screen Flip (v1.04)

100% hardware screen flip mod for the **SIGMA BF (firmware v1.04)**—zero CPU frame copies, zero recording impact, and **RAM-only** (never writes to flash/eMMC; power-cycling reverts completely to stock).

## Quick Start

Plug your SIGMA BF into your Mac via USB-C in **MTP mode**, then run:

```sh
/Users/willy/Developer/bf/bf-screen-flip
```

That's it! The script automatically handles macOS's `ptpcamerad` / `icdd` daemons, checks whether the mod is already installed, installs the resident module into camera RAM, and exits cleanly.

### Commands

```sh
./bf-screen-flip              # Install into connected BF RAM (default)
./bf-screen-flip status       # Show live mode, menu taps, and 3-finger gesture count
./bf-screen-flip uninstall    # Revert to stock firmware in RAM without rebooting
./bf-screen-flip install --force --rebuild   # Force recompile and reinstall
./bf-screen-flip test         # Run offline Unicorn AArch64 verification suite
```

### On-Camera Controls

1. **`...` → Monitor Settings (5th circular button):**
   - Cycles **Off (`FLIP`) → Mirror (`MIR`) → 180° (`180`) → 180° + Mirror (`180M`)**.
   - Automatically inverts multi-touch coordinates 180° whenever the UI is rotated 180°, and re-applies the flip after LCD sleep/wake.
2. **3-finger tap in Shooting Mode (Still or Movie Live View):**
   - Quick intentional 3-finger tap (`3 down` within ~190 ms → `3 up` within ~380 ms, ≤ 80 px drag) toggles directly between **Normal (`Off`)** and **180° + Mirror** with haptic feedback.
   - Ignored in menus and playback; rejects slow holds, drags, late 3rd fingers, and 4-finger grabs; suppresses AF-point taps.

---

## Technical Summary (BF Firmware 1.04)

| Component | BF 1.04 Address / Detail | Role |
|---|---|---|
| Rear LCD panel | **Sharp `LS032B3SX`** (`1080×682`) | **FocalTech `FT8719`** MIPI-DSI TDDI (`ff 87 19 01`) with both `U2D` & `D2U` GOA tables loaded at boot (`0x4d3c9ef30`) |
| Live MIPI TX | `0x4d32217a0` → `0x4d308e450` | Native HS Generic Long Write (`dt = 0x29`) sends DCS `0x36` live during Video Mode |
| OSD H-Mirror | `0x16486690` (L4) & `0x16487690` (L8) | Horizontal-only `0x1` cancels panel H-mirror without vertical OSD flip (`0x100`), avoiding the floating Cancel widget |
| Touch inversion | `0x4d32227c0` (`0x4d3222908` / `0x4d3222a30`) | In-place 5-word patch flips `(x, y)` 180° across all 4 touch slots |
| Resident hooks | `0x4d33671f0`, `0x4d33466fc`, `0x4d3346a10`, `0x4d32225b8`, `0x4d3245f94` | Monitor Settings button draw, center label, tap handler, LCD wake `DISPON`, and raw 4-finger touch poll |

### Hardware 4-Mode Matrix

| Mode | `FT8719` DCS `0x36` | OSD L4 & L8 | Touch 180° | Result on LCD |
|---|---|---|---|---|
| **Off** | `0x00` | `0x0` | Off | Normal video + normal UI |
| **Mirror** | `0x02` (`SS`) | `0x1` | Off | Mirrored video + upright readable UI |
| **180°** | `0x03` (`GS\|SS`) | `0x0` | On | 180° video + 180° UI |
| **180° + Mirror** | `0x01` (`GS`) | `0x1` | On | 180°+mirrored video + 180° readable UI |

## Files

- `bf-screen-flip` — Top-level executable launcher for everyday use.
- `src/bf_menu_resident.S` & `src/bf_menu_mod.c` — Cortex-A53 resident hooks, circular RGBA4444 button + icon renderer, DCS/OSD/touch controller, and 3-finger Live View gesture detector.
- `src/bf_menu_loader.c` — Single-shot RAM installer/uninstaller (allocates 16 KiB permanent heap via `0x4d330c850`, restores byte-for-byte on uninstall).
- `tools/bf_menu_installer.py` — Build/install/status/uninstall CLI with auto-detection and macOS PTP daemon management.
- `tools/vendor/` — Vendored USB MTP transport (`live_stage.py`, `display_mmio.py`).
- `tools/bf_hw_flip.py` & `src/bf_hw_flip.c` — Standalone low-level hardware flip CLI (`dsi-dump`, `dcs36`, `mode`, `restore`).
- `tests/test_bf_menu_mod.py` & `tests/test_bf_hw_flip.py` — Offline Unicorn AArch64 end-to-end test suites against `live-rtos-dump.bin`.
