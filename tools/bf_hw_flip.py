#!/usr/bin/env python3
"""Build, inspect, and run the SIGMA BF 1.04 hardware screen-flip payload.

Uses the verified volatile RAM-only MTP transport from bf-write-primitive-20261104
(never writes flash or persistent camera settings).
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_C = ROOT / "src" / "bf_hw_flip.c"
LINKER_LD = ROOT / "src" / "payload.ld"
BUILD_DIR = ROOT / "build"
PAYLOAD_ELF = BUILD_DIR / "bf_hw_flip.elf"
PAYLOAD_BIN = BUILD_DIR / "bf_hw_flip.bin"

DEVKIT_PRIMITIVE = Path(
    "/Users/willy/Downloads/SIGMAfp_devkit_20260926/research/display/bf-write-primitive-20261104"
)
LLVM_BIN = Path("/opt/homebrew/opt/llvm/bin")

# Layout inside the RTOS payload buffer (base = [CACHE_SLOT] + PAYLOAD_OFF):
#   +0x0000      : trampoline (loads x0=cmd, x1=res, branches to code_off, returns w0=0)
#   +code_off    : compiled bf_hw_flip.bin (dynamically 4 KiB page-aligned for ADRP)
#   +cmd_off     : bf_cmd_t (168 bytes)
#   +res_off     : bf_result_t (64 bytes)
TRAMPOLINE_MAX = 0x100
CODE_MAX_SIZE = 0x2000


def compute_layout(base_addr: int) -> tuple[int, int, int]:
    """Return (code_off, cmd_off, res_off) with (base_addr + code_off) 4 KiB-aligned."""
    code_addr = (base_addr + TRAMPOLINE_MAX + 0xFFF) & ~0xFFF
    code_off = code_addr - base_addr
    cmd_off = code_off + CODE_MAX_SIZE
    res_off = cmd_off + 0x200
    return code_off, cmd_off, res_off

OP_DSI_DUMP = 1
OP_DCS_SHORT = 2
OP_DCS_LONG = 3
OP_DCS_HOLD = 4
OP_OSD_LOCK = 5
OP_OSD_RESTORE = 6
OP_APPLY_MODE = 7

FLAG_USE_LP_IN_VID = 1 << 0
FLAG_USE_SHORT_TX = 1 << 1
FLAG_ALSO_SET_OSD4 = 1 << 2
FLAG_USE_LP_CMD_MODE = 1 << 3
FLAG_TOUCH_180 = 1 << 4

CMD_FMT = "<10I128s"
RES_FMT = "<Ii14I"
RES_FIELDS = (
    "magic",
    "rc",
    "dsi_mode_cfg",
    "dsi_vid_mode_cfg",
    "dsi_cmd_mode_cfg",
    "dsi_cmd_pkt_status",
    "dsi_lpclk_ctrl",
    "dsi_phy_status",
    "osd4_before",
    "osd4_after",
    "osd8_before",
    "osd4_insn_after",
    "global_lanes",
    "global_mode_cfg",
    "global_cmd_cfg",
    "pkts_sent",
)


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


def build_trampoline(base_addr: int) -> bytes:
    """Storage-callback trampoline: invokes bf_hw_flip_entry(cmd, res) and returns 0."""
    code_off, cmd_off, res_off = compute_layout(base_addr)
    insns: list[int] = [
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0x910003FD,  # mov x29, sp
    ]
    load_imm64(0, base_addr + cmd_off, insns)
    load_imm64(1, base_addr + res_off, insns)
    load_imm64(16, base_addr + code_off, insns)
    insns.append(0xD63F0200)  # blr x16
    insns.append(0x52800000)  # mov w0, #0 (storage callback success)
    insns.append(0xA8C17BFD)  # ldp x29, x30, [sp], #16
    insns.append(0xD65F03C0)  # ret
    raw = struct.pack(f"<{len(insns)}I", *insns)
    assert len(raw) <= TRAMPOLINE_MAX, f"trampoline too big: {len(raw)}"
    return raw


def pack_cmd(
    op: int,
    flags: int = 0,
    dt: int = 0x15,
    cmd: int = 0x36,
    val: int = 0x00,
    restore_val: int = 0x00,
    hold_ms: int = 0,
    osd4_val: int = 0,
    seq: bytes = b"",
) -> bytes:
    if len(seq) > 128:
        raise ValueError("command sequence exceeds 128 bytes")
    return struct.pack(
        CMD_FMT,
        op,
        flags,
        dt,
        cmd,
        val,
        restore_val,
        hold_ms,
        osd4_val,
        len(seq),
        0,
        seq.ljust(128, b"\x00"),
    )


def unpack_result(raw: bytes) -> dict:
    vals = struct.unpack(RES_FMT, raw)
    out = {}
    for k, v in zip(RES_FIELDS, vals):
        if k in ("rc", "pkts_sent", "global_lanes", "global_mode_cfg"):
            out[k] = v
        else:
            out[k] = f"0x{v:08x}"
    return out


def compile_payload() -> bytes:
    """Compile src/bf_hw_flip.c into a flat PIC AArch64 binary."""
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    obj_path = BUILD_DIR / "bf_hw_flip.o"
    ld_lld = Path("/opt/homebrew/bin/ld.lld")
    if not ld_lld.exists():
        ld_lld = LLVM_BIN / "ld.lld"
    objcopy = LLVM_BIN / "llvm-objcopy"
    nm_bin = LLVM_BIN / "llvm-nm"

    subprocess.run(
        [
            "clang",
            "-target",
            "aarch64-none-elf",
            "-mcpu=cortex-a53",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-exceptions",
            "-fPIE",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            str(SRC_C),
            "-o",
            str(obj_path),
        ],
        check=True,
    )

    # Verify zero undefined external symbols
    nm_out = subprocess.check_output([str(nm_bin), "-u", str(obj_path)], text=True).strip()
    if nm_out:
        raise RuntimeError(f"Unexpected undefined symbols in payload:\n{nm_out}")

    subprocess.run(
        [
            str(ld_lld),
            "-T",
            str(LINKER_LD),
            "--no-dynamic-linker",
            "-nostdlib",
            str(obj_path),
            "-o",
            str(PAYLOAD_ELF),
        ],
        check=True,
    )
    subprocess.run(
        [str(objcopy), "-O", "binary", str(PAYLOAD_ELF), str(PAYLOAD_BIN)],
        check=True,
    )
    blob = PAYLOAD_BIN.read_bytes()
    assert len(blob) <= CODE_MAX_SIZE, f"payload too large: {len(blob)} B"
    return blob


def assemble_blob(base_addr: int, cmd_bytes: bytes) -> tuple[bytes, int]:
    code = PAYLOAD_BIN.read_bytes() if PAYLOAD_BIN.exists() else compile_payload()
    code_off, cmd_off, res_off = compute_layout(base_addr)
    tramp = build_trampoline(base_addr)
    img = bytearray(res_off + struct.calcsize(RES_FMT))
    img[0 : len(tramp)] = tramp
    img[code_off : code_off + len(code)] = code
    img[cmd_off : cmd_off + len(cmd_bytes)] = cmd_bytes
    return bytes(img), res_off


def run_on_camera(cmd_bytes: bytes, settle: float = 2.5) -> dict:
    """Upload and trigger the single-shot RAM payload over MTP (0x900a/0x900b)."""
    if str(DEVKIT_PRIMITIVE) not in sys.path:
        sys.path.insert(0, str(DEVKIT_PRIMITIVE))
    import live_stage as ls
    import display_mmio as dm

    compile_payload()
    mmio = dm.Mmio()
    try:
        if not mmio.wait_health(45.0):
            raise SystemExit("camera MTP endpoint unhealthy before command")
        if mmio.slot() != ls.ORIGINAL_CALLBACK:
            raise SystemExit(f"unexpected callback slot: {hex(mmio.slot())}")

        base = mmio.buf + ls.PAYLOAD_OFF
        blob, res_off = assemble_blob(base, cmd_bytes)

        st = ls.ptp_write(mmio.dev, mmio.out_ep, mmio.in_ep, base, blob, 0x71)
        if st != 0x2001:
            raise SystemExit(f"payload write rejected: {hex(st)}")

        # Verify readback before triggering
        back = None
        for _ in range(20):
            time.sleep(0.5)
            st, back = ls.ptp_read(mmio.dev, mmio.out_ep, mmio.in_ep, base, len(blob), 0x72)
            if back == blob:
                break
        if back != blob:
            raise SystemExit("payload readback mismatch; aborting without triggering")

        # Trigger via storage callback slot
        st = ls.ptp_write(
            mmio.dev, mmio.out_ep, mmio.in_ep, ls.CALLBACK_SLOT, struct.pack("<Q", base), 0x73
        )
        if st != 0x2001:
            raise SystemExit(f"trigger write rejected: {hex(st)}")

        time.sleep(settle)
        if not mmio.wait_health(60.0):
            raise SystemExit("MTP did not recover after payload")
        if mmio.slot() != ls.ORIGINAL_CALLBACK:
            raise SystemExit(f"callback not restored: {hex(mmio.slot())}")

        st, res_raw = ls.ptp_read(
            mmio.dev,
            mmio.out_ep,
            mmio.in_ep,
            base + res_off,
            struct.calcsize(RES_FMT),
            0x74,
        )
        if st != 0x2001 or not res_raw or len(res_raw) != struct.calcsize(RES_FMT):
            raise SystemExit("result readback failed")
        return unpack_result(res_raw)
    finally:
        mmio.close()


def main() -> None:
    p = argparse.ArgumentParser(description="SIGMA BF 1.04 hardware flip controller")
    sub = p.add_subparsers(dest="subcmd", required=True)

    sub.add_parser("build", help="Compile payload offline and verify size/symbols")
    sub.add_parser("dsi-dump", help="Read-only live dump of DWC MIPI-DSI and OSD registers")

    p_dcs = sub.add_parser("dcs36", help="Send FT8719 MIPI DCS 0x36 (MADCTL) command live")
    p_dcs.add_argument("val", help="Hex byte value (e.g. 0x03, 0x02, 0x01, 0xC0, 0x00)")
    p_dcs.add_argument("--dt", default="0x15", help="DSI data type: 0x15 (short), 0x39 (DCS long), 0x29 (gen long)")
    p_dcs.add_argument("--lp", action="store_true", help="Enable VID_MODE_CFG.lp_cmd_en during TX")
    p_dcs.add_argument("--hold", type=int, default=0, help="Hold N seconds then auto-restore 0x00")
    p_dcs.add_argument("--osd4", default=None, help="Optional OSD Layer 4 value (e.g. 0x1)")

    p_mode = sub.add_parser("mode", help="Atomic 1-shot hardware flip mode (panel + OSD + touch)")
    p_mode.add_argument("preset", choices=("off", "180", "mirror", "180-mirror"))
    p_mode.add_argument("--dcs-val", default=None, help="Override FT8719 0x36 byte (defaults to live-verified preset)")
    p_mode.add_argument("--dt", default="0x29", help="DSI data type (default: 0x29 native HS generic long write)")
    p_mode.add_argument("--lp", action="store_true", help="Enable VID_MODE_CFG.lp_cmd_en during TX")
    p_mode.add_argument("--no-touch", action="store_true", help="Do not invert touch in 180/180-mirror modes")

    p_rest = sub.add_parser("restore", help="Atomic 1-shot restore: panel 0x36=0x00, OSD4/8=0, stock touch & RTOS")
    p_rest.add_argument("--dt", default="0x29", help="DSI data type used for 0x36=0x00")
    p_rest.add_argument("--lp", action="store_true")

    args = p.parse_args()

    if args.subcmd == "build":
        blob = compile_payload()
        print(json.dumps({"ok": True, "payload_bin": str(PAYLOAD_BIN), "bytes": len(blob)}, indent=2))
        return

    if args.subcmd == "dsi-dump":
        res = run_on_camera(pack_cmd(OP_DSI_DUMP))
        print(json.dumps(res, indent=2))
        return

    if args.subcmd == "dcs36":
        val = int(args.val, 0) & 0xFF
        dt = int(args.dt, 0) & 0x3F
        flags = FLAG_USE_LP_IN_VID if args.lp else 0
        osd4 = 0
        if args.osd4 is not None:
            flags |= FLAG_ALSO_SET_OSD4
            osd4 = int(args.osd4, 0)

        if args.hold > 0:
            if dt in (0x05, 0x15, 0x13, 0x23):
                flags |= FLAG_USE_SHORT_TX
            cmd_bytes = pack_cmd(
                OP_DCS_HOLD,
                flags=flags,
                dt=dt,
                cmd=0x36,
                val=val,
                restore_val=0x00,
                hold_ms=args.hold * 1000,
                osd4_val=osd4,
            )
            res = run_on_camera(cmd_bytes, settle=args.hold + 3.0)
        elif dt in (0x05, 0x15, 0x13, 0x23):
            cmd_bytes = pack_cmd(OP_DCS_SHORT, flags=flags, dt=dt, cmd=0x36, val=val, osd4_val=osd4)
            res = run_on_camera(cmd_bytes)
        else:
            seq = bytes([2, 0x36, val])
            cmd_bytes = pack_cmd(OP_DCS_LONG, flags=flags, dt=dt, seq=seq, osd4_val=osd4)
            res = run_on_camera(cmd_bytes)
        print(json.dumps(res, indent=2))
        return

    if args.subcmd == "mode":
        # Live-verified FocalTech FT8719 (Sharp LS032B3SX) DCS 0x36 mapping:
        #   bit 0 (0x01) = GS (vertical flip)
        #   bit 1 (0x02) = SS (horizontal mirror)
        # Tuple: (dcs36_val, osd4_8_val, touch_180)
        preset_map = {
            "off": (0x00, 0x0, False),
            "180": (0x03, 0x0, True),
            "mirror": (0x02, 0x1, False),
            "180-mirror": (0x01, 0x1, True),
        }
        default_dcs, osd_val, touch_180 = preset_map[args.preset]
        if args.no_touch:
            touch_180 = False
        dcs_val = (int(args.dcs_val, 0) & 0xFF) if args.dcs_val is not None else default_dcs
        dt = int(args.dt, 0) & 0x3F
        flags = FLAG_USE_LP_IN_VID if args.lp else 0
        if dt in (0x05, 0x15, 0x13, 0x23):
            flags |= FLAG_USE_SHORT_TX
        if touch_180:
            flags |= FLAG_TOUCH_180

        cmd_bytes = pack_cmd(
            OP_APPLY_MODE,
            flags=flags,
            dt=dt,
            cmd=0x36,
            val=dcs_val,
            osd4_val=osd_val,
        )
        res = run_on_camera(cmd_bytes)
        print(
            json.dumps(
                {
                    "preset": args.preset,
                    "dcs36": hex(dcs_val),
                    "osd4_8": hex(osd_val),
                    "touch_180": touch_180,
                    "result": res,
                },
                indent=2,
            )
        )
        return

    if args.subcmd == "restore":
        dt = int(args.dt, 0) & 0x3F
        flags = FLAG_USE_LP_IN_VID if args.lp else 0
        if dt in (0x05, 0x15, 0x13, 0x23):
            flags |= FLAG_USE_SHORT_TX
        cmd_bytes = pack_cmd(
            OP_APPLY_MODE,
            flags=flags,
            dt=dt,
            cmd=0x36,
            val=0x00,
            osd4_val=0x0,
        )
        res = run_on_camera(cmd_bytes)
        print(json.dumps({"preset": "off", "restored": True, "result": res}, indent=2))
        return


if __name__ == "__main__":
    main()
