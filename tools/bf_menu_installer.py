#!/usr/bin/env python3
"""Build, install, inspect, and uninstall the SIGMA BF 1.04 Monitor Settings Screen Flip mod.

RAM-only and 100% reversible (zero flash writes).
"""

import argparse
import contextlib
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
BUILD_DIR = ROOT / "build"
VENDOR_DIR = ROOT / "tools" / "vendor"
LLVM_BIN = Path("/opt/homebrew/opt/llvm/bin")
LD_LLD = Path("/opt/homebrew/bin/ld.lld")
DEVKIT_PRIMITIVE = Path(
    "/Users/willy/Downloads/SIGMAfp_devkit_20260926/research/display/bf-write-primitive-20261104"
)

MODE_NAMES = {
    0: "Off (Normal)",
    1: "Mirror",
    2: "180°",
    3: "180° + Mirror",
}
HOOK_BAR_ADDR = 0x4D33671F0
HOOK_BAR_ORIG = (0x910123E1, 0x97FFFB3F, 0x394137E0, 0xB9404BE5)

RES_BIN = BUILD_DIR / "bf_menu_resident.bin"
RES_ELF = BUILD_DIR / "bf_menu_resident.elf"
LDR_BIN = BUILD_DIR / "bf_menu_loader.bin"
LDR_ELF = BUILD_DIR / "bf_menu_loader.elf"

LOADER_OP_INSTALL = 1
LOADER_OP_UNINSTALL = 2

LDR_CMD_FMT = "<IIQQ"
LDR_RES_FMT = "<IiQQII"
RES_HDR_FMT = "<IIIIiIIIIIIIIII"

TRAMPOLINE_MAX = 0x100
LOADER_MAX_SIZE = 0x1000


def movz_x(rd: int, imm16: int, shift: int = 0) -> int:
    return 0xD2800000 | ((shift // 16) << 21) | (imm16 << 5) | rd


def movk_x(rd: int, imm16: int, shift: int = 0) -> int:
    return 0xF2800000 | ((shift // 16) << 21) | (imm16 << 5) | rd


def load_imm64(rd: int, value: int, out: list[int]) -> None:
    out.append(movz_x(rd, value & 0xFFFF, 0))
    for shift in (16, 32, 48):
        part = (value >> shift) & 0xFFFF
        if part:
            out.append(movk_x(rd, part, shift))


def compute_layout(base_addr: int) -> tuple[int, int, int, int]:
    """Return (ldr_off, cmd_off, res_off, resident_src_off) with ldr_off 4 KiB-aligned."""
    ldr_addr = (base_addr + TRAMPOLINE_MAX + 0xFFF) & ~0xFFF
    ldr_off = ldr_addr - base_addr
    cmd_off = ldr_off + LOADER_MAX_SIZE
    res_off = cmd_off + 0x100
    resident_src_off = res_off + 0x100
    return ldr_off, cmd_off, res_off, resident_src_off


def compile_all() -> tuple[bytes, bytes]:
    """Compile both bf_menu_resident.bin and bf_menu_loader.bin for Cortex-A53."""
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    objcopy = LLVM_BIN / "llvm-objcopy"
    nm_bin = LLVM_BIN / "llvm-nm"
    cflags = [
        "clang",
        "-target",
        "aarch64-none-elf",
        "-mcpu=cortex-a53",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-fno-exceptions",
        "-fno-pie",
        "-fno-pic",
        "-fno-jump-tables",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]

    # 1. Resident module (asm + C)
    res_s_o = BUILD_DIR / "bf_menu_resident.o"
    res_c_o = BUILD_DIR / "bf_menu_mod.o"
    subprocess.run(cflags + ["-c", str(SRC_DIR / "bf_menu_resident.S"), "-o", str(res_s_o)], check=True)
    subprocess.run(cflags + ["-c", str(SRC_DIR / "bf_menu_mod.c"), "-o", str(res_c_o)], check=True)
    subprocess.run(
        [
            str(LD_LLD),
            "-T",
            str(SRC_DIR / "resident.ld"),
            "--no-dynamic-linker",
            "-nostdlib",
            str(res_s_o),
            str(res_c_o),
            "-o",
            str(RES_ELF),
        ],
        check=True,
    )
    nm_res = subprocess.check_output([str(nm_bin), "-u", str(RES_ELF)], text=True).strip()
    if nm_res:
        raise RuntimeError(f"Undefined symbols in resident module:\n{nm_res}")
    subprocess.run([str(objcopy), "-O", "binary", str(RES_ELF), str(RES_BIN)], check=True)

    # 2. Loader module
    ldr_o = BUILD_DIR / "bf_menu_loader.o"
    subprocess.run(cflags + ["-c", str(SRC_DIR / "bf_menu_loader.c"), "-o", str(ldr_o)], check=True)
    subprocess.run(
        [
            str(LD_LLD),
            "-T",
            str(SRC_DIR / "payload.ld"),
            "--entry=bf_menu_loader_entry",
            "--no-dynamic-linker",
            "-nostdlib",
            str(ldr_o),
            "-o",
            str(LDR_ELF),
        ],
        check=True,
    )
    nm_ldr = subprocess.check_output([str(nm_bin), "-u", str(LDR_ELF)], text=True).strip()
    if nm_ldr:
        raise RuntimeError(f"Undefined symbols in loader module:\n{nm_ldr}")
    subprocess.run([str(objcopy), "-O", "binary", str(LDR_ELF), str(LDR_BIN)], check=True)

    res_bytes = RES_BIN.read_bytes()
    ldr_bytes = LDR_BIN.read_bytes()
    assert len(res_bytes) <= 0x3000, f"resident too big: {len(res_bytes)}"
    assert len(ldr_bytes) <= LOADER_MAX_SIZE, f"loader too big: {len(ldr_bytes)}"
    return res_bytes, ldr_bytes


def load_or_compile(rebuild: bool = False) -> tuple[bytes, bytes]:
    """Return (resident_bytes, loader_bytes), compiling only if needed or requested."""
    srcs = [
        SRC_DIR / "bf_menu_resident.S",
        SRC_DIR / "bf_menu_mod.c",
        SRC_DIR / "bf_menu_loader.c",
        SRC_DIR / "resident.ld",
        SRC_DIR / "payload.ld",
    ]
    if not rebuild and RES_BIN.exists() and LDR_BIN.exists():
        newest_src = max(p.stat().st_mtime for p in srcs if p.exists())
        oldest_bin = min(RES_BIN.stat().st_mtime, LDR_BIN.stat().st_mtime)
        if oldest_bin >= newest_src:
            return RES_BIN.read_bytes(), LDR_BIN.read_bytes()
    return compile_all()


def assemble_loader_blob(
    base_addr: int, op: int, existing_alloc: int = 0, rebuild: bool = False
) -> tuple[bytes, int]:
    res_bytes, ldr_bytes = load_or_compile(rebuild=rebuild)
    ldr_off, cmd_off, res_off, src_off = compute_layout(base_addr)

    insns: list[int] = [0xA9BF7BFD, 0x910003FD]  # stp x29, x30, [sp,#-16]!; mov x29, sp
    load_imm64(0, base_addr + cmd_off, insns)
    load_imm64(1, base_addr + res_off, insns)
    load_imm64(16, base_addr + ldr_off, insns)
    insns += [0xD63F0200, 0x52800000, 0xA8C17BFD, 0xD65F03C0]  # blr x16; mov w0,#0; ldp; ret
    tramp = struct.pack(f"<{len(insns)}I", *insns)
    assert len(tramp) <= TRAMPOLINE_MAX

    cmd_bytes = struct.pack(
        LDR_CMD_FMT,
        op,
        len(res_bytes) if op == LOADER_OP_INSTALL else 0,
        base_addr + src_off if op == LOADER_OP_INSTALL else 0,
        existing_alloc,
    )
    total = src_off + (len(res_bytes) if op == LOADER_OP_INSTALL else 0)
    img = bytearray(total)
    img[0 : len(tramp)] = tramp
    img[ldr_off : ldr_off + len(ldr_bytes)] = ldr_bytes
    img[cmd_off : cmd_off + len(cmd_bytes)] = cmd_bytes
    if op == LOADER_OP_INSTALL:
        img[src_off : src_off + len(res_bytes)] = res_bytes
    return bytes(img), res_off


def unpack_loader_res(raw: bytes) -> dict:
    magic, rc, alloc_raw, rbase, bar_cnt, bar_id4 = struct.unpack(LDR_RES_FMT, raw)
    return {
        "magic": f"0x{magic:08x}",
        "rc": rc,
        "alloc_raw": f"0x{alloc_raw:09x}",
        "resident_base": f"0x{rbase:09x}",
        "bar_count_after": bar_cnt,
        "bar_id4_after": f"0x{bar_id4:x}",
    }


def _import_transport():
    for d in (VENDOR_DIR, DEVKIT_PRIMITIVE):
        if d.exists() and str(d) not in sys.path:
            sys.path.insert(0, str(d))
    import live_stage as ls
    import display_mmio as dm

    return ls, dm


@contextlib.contextmanager
def manage_macos_ptp(keep_stopped: bool = False):
    """Temporarily release macOS ptpcamerad/icdd so pyusb can claim 1003:c462."""
    stopped: list[str] = []
    if sys.platform == "darwin":
        uid = os.getuid()
        agents = [
            ("ptpcamerad", "/System/Library/LaunchAgents/com.apple.ptpcamerad.plist"),
            ("icdd", "/System/Library/LaunchAgents/com.apple.icdd.plist"),
        ]
        for proc, plist in agents:
            chk = subprocess.run(["pgrep", "-x", proc], capture_output=True)
            if chk.returncode == 0 and Path(plist).exists():
                subprocess.run(
                    ["launchctl", "bootout", f"gui/{uid}", plist],
                    capture_output=True,
                )
                stopped.append(plist)
        if stopped:
            time.sleep(0.5)
    try:
        yield
    finally:
        if stopped and not keep_stopped and sys.platform == "darwin":
            uid = os.getuid()
            for plist in reversed(stopped):
                subprocess.run(
                    ["launchctl", "bootstrap", f"gui/{uid}", plist],
                    capture_output=True,
                )


def detect_live_resident(mmio, ls) -> int | None:
    """Inspect Hook 1 at 0x4d33671f0 to find the live resident_base (or None if stock)."""
    st, raw = ls.ptp_read(mmio.dev, mmio.out_ep, mmio.in_ep, HOOK_BAR_ADDR, 16, 0x97)
    if st != 0x2001 or not raw or len(raw) != 16:
        return None
    w0, w1, w2, w3 = struct.unpack("<4I", raw)
    if (w0, w1, w2, w3) == HOOK_BAR_ORIG:
        return None
    if w0 == 0x58000050 and w1 == 0xD61F0200:
        target = w2 | (w3 << 32)
        rbase = target & ~0xFFF
        st2, hdr = ls.ptp_read(mmio.dev, mmio.out_ep, mmio.in_ep, rbase, 4, 0x98)
        if st2 == 0x2001 and hdr and struct.unpack("<I", hdr)[0] == 0x4D464642:
            return rbase
    return None


def _read_status_mmio(mmio, ls, rbase: int | None) -> dict:
    if rbase is None:
        rbase = detect_live_resident(mmio, ls)
    st2, d2 = ls.ptp_read(mmio.dev, mmio.out_ep, mmio.in_ep, 0x4D70354D8, 32, 0x96)
    bar = struct.unpack("<8I", d2)
    if rbase is None:
        return {
            "installed": False,
            "bar_count": bar[1],
            "bar_ids": [hex(x) for x in bar[2 : 2 + min(bar[1], 6)]],
        }
    st1, d1 = ls.ptp_read(
        mmio.dev, mmio.out_ep, mmio.in_ep, rbase, struct.calcsize(RES_HDR_FMT), 0x95
    )
    hdr = struct.unpack(RES_HDR_FMT, d1)
    return {
        "installed": True,
        "resident_base": f"0x{rbase:09x}",
        "magic": f"0x{hdr[0]:08x}",
        "flip_mode": hdr[1],
        "flip_mode_name": MODE_NAMES.get(hdr[1], str(hdr[1])),
        "tap_count": hdr[2],
        "wake_count": hdr[3],
        "last_rc": hdr[4],
        "gesture_enable": hdr[10],
        "gesture_count": hdr[11],
        "touch_latched": hdr[13],
        "touch_cooldown": hdr[14],
        "bar_count": bar[1],
        "bar_ids": [hex(x) for x in bar[2:7]],
    }


def run_loader(
    op: int,
    existing_alloc: int = 0,
    rebuild: bool = False,
    force: bool = False,
    keep_ptp_stopped: bool = False,
) -> dict:
    ls, dm = _import_transport()
    with manage_macos_ptp(keep_stopped=keep_ptp_stopped):
        try:
            mmio = dm.Mmio()
        except Exception as exc:
            raise SystemExit(
                f"Could not connect to SIGMA BF over USB ({exc}).\n"
                "Make sure the camera is powered on, connected via USB-C, and set to MTP mode."
            )
        try:
            if not mmio.wait_health(45.0):
                raise SystemExit("camera MTP endpoint unhealthy")
            if mmio.slot() != ls.ORIGINAL_CALLBACK:
                raise SystemExit(f"unexpected callback slot: {hex(mmio.slot())}")

            if op == LOADER_OP_INSTALL and not force:
                existing = detect_live_resident(mmio, ls)
                if existing is not None:
                    info = _read_status_mmio(mmio, ls, existing)
                    info["already_installed"] = True
                    return info

            base = mmio.buf + ls.PAYLOAD_OFF
            blob, res_off = assemble_loader_blob(
                base, op, existing_alloc=existing_alloc, rebuild=rebuild
            )
            st = ls.ptp_write(mmio.dev, mmio.out_ep, mmio.in_ep, base, blob, 0x91)
            if st != 0x2001:
                raise SystemExit(f"write rejected: {hex(st)}")

            back = None
            for _ in range(20):
                time.sleep(0.5)
                st, back = ls.ptp_read(mmio.dev, mmio.out_ep, mmio.in_ep, base, len(blob), 0x92)
                if back == blob:
                    break
            if back != blob:
                raise SystemExit("loader readback mismatch; aborting")

            st = ls.ptp_write(
                mmio.dev, mmio.out_ep, mmio.in_ep, ls.CALLBACK_SLOT, struct.pack("<Q", base), 0x93
            )
            if st != 0x2001:
                raise SystemExit(f"trigger rejected: {hex(st)}")

            time.sleep(2.5)
            if not mmio.wait_health(60.0):
                raise SystemExit("MTP did not recover")
            if mmio.slot() != ls.ORIGINAL_CALLBACK:
                raise SystemExit(f"callback not restored: {hex(mmio.slot())}")

            st, raw = ls.ptp_read(
                mmio.dev, mmio.out_ep, mmio.in_ep, base + res_off, struct.calcsize(LDR_RES_FMT), 0x94
            )
            if st != 0x2001 or not raw or len(raw) != struct.calcsize(LDR_RES_FMT):
                raise SystemExit("result readback failed")
            return unpack_loader_res(raw)
        finally:
            mmio.close()


def read_status(rbase: int | None = None, keep_ptp_stopped: bool = False) -> dict:
    ls, dm = _import_transport()
    with manage_macos_ptp(keep_stopped=keep_ptp_stopped):
        try:
            mmio = dm.Mmio()
        except Exception as exc:
            raise SystemExit(
                f"Could not connect to SIGMA BF over USB ({exc}).\n"
                "Make sure the camera is powered on, connected via USB-C, and set to MTP mode."
            )
        try:
            return _read_status_mmio(mmio, ls, rbase)
        finally:
            mmio.close()


def _print_human_status(st: dict) -> None:
    if not st.get("installed"):
        print("SIGMA BF Screen Flip: NOT installed (stock firmware)")
        print(f"  Monitor Settings buttons: {st['bar_count']} ({', '.join(st['bar_ids'])})")
        return
    print(f"SIGMA BF Screen Flip: INSTALLED @ {st['resident_base']}")
    print(f"  Current mode      : {st['flip_mode_name']} (mode {st['flip_mode']})")
    print(f"  Monitor Settings  : {st['bar_count']} buttons (Screen Flip = 0x1c)")
    print(f"  3-finger tap      : {'ON' if st['gesture_enable'] else 'OFF'} (Live View -> Normal <-> 180° + Mirror)")
    print(f"  Counters          : menu_taps={st['tap_count']}, 3finger_taps={st['gesture_count']}, lcd_wakes={st['wake_count']}")


def main() -> None:
    p = argparse.ArgumentParser(
        prog="bf-screen-flip",
        description="SIGMA BF 1.04 hardware Screen Flip mod (Monitor Settings button + 3-finger shooting tap). RAM-only.",
    )
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p.add_argument(
        "--keep-ptp-stopped",
        action="store_true",
        help="Do not restart macOS ptpcamerad/icdd after running",
    )
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("build", help="Compile AArch64 resident + loader binaries")
    pi = sub.add_parser("install", help="Install Screen Flip mod into BF RAM (default)")
    pi.add_argument("--reuse-alloc", default="0", help="Optional existing alloc pointer to overwrite")
    pi.add_argument("--force", action="store_true", help="Reinstall even if already active")
    pi.add_argument("--rebuild", action="store_true", help="Force recompile before installing")

    sub.add_parser("uninstall", help="Restore stock BF firmware in RAM without rebooting")

    ps = sub.add_parser("status", help="Inspect live Screen Flip status on connected BF")
    ps.add_argument("resident_base", nargs="?", default=None, help="Optional hex resident_base (auto-detected if omitted)")

    args = p.parse_args()
    cmd = args.cmd or "install"

    if cmd == "build":
        r, l = compile_all()
        out = {"resident_bytes": len(r), "loader_bytes": len(l)}
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(f"Built OK: resident={len(r)} B, loader={len(l)} B")
    elif cmd == "install":
        res = run_loader(
            LOADER_OP_INSTALL,
            existing_alloc=int(getattr(args, "reuse_alloc", "0"), 0),
            rebuild=getattr(args, "rebuild", False),
            force=getattr(args, "force", False),
            keep_ptp_stopped=args.keep_ptp_stopped,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        elif res.get("already_installed"):
            print("Already installed on this camera (use --force to reinstall).")
            _print_human_status(res)
        else:
            print(f"Installed SIGMA BF Screen Flip @ {res['resident_base']} (rc={res['rc']})")
            print("  • Menu button : ... -> Monitor Settings -> 5th circular button (Off / Mirror / 180° / 180° + Mirror)")
            print("  • Quick toggle: 3-finger tap in Still or Movie Live View (Normal <-> 180° + Mirror)")
            print("  • Volatile    : RAM-only; power-cycle or run 'bf-screen-flip uninstall' to revert.")
    elif cmd == "uninstall":
        res = run_loader(LOADER_OP_UNINSTALL, keep_ptp_stopped=args.keep_ptp_stopped)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Uninstalled cleanly (rc={res['rc']}, Monitor Settings buttons restored to {res['bar_count_after']}).")
    elif cmd == "status":
        rb = int(args.resident_base, 0) if args.resident_base else None
        st = read_status(rb, keep_ptp_stopped=args.keep_ptp_stopped)
        if args.json:
            print(json.dumps(st, indent=2))
        else:
            _print_human_status(st)


if __name__ == "__main__":
    main()
