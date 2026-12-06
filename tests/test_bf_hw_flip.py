#!/usr/bin/env python3
"""Offline Unicorn AArch64 verification of bf_hw_flip.c against the REAL BF 1.04 RTOS dump.

Executes the compiled AArch64 payload + trampoline directly against the real machine
code of:
  - 0x4d32217a0 (RTOS MIPI-DSI long-packet wrapper)
  - 0x4d308e1d0 (MIPI LPCLK_CTRL helper)
  - 0x4d308e2b0 (IM_MIPI_Set_DPI_Resolution)
  - 0x4d308e450 (IM_MIPI_Packet_Transmission)
  - 0x4d3007fc0 (RTOS memcpy)
  - 0x4d30854f0 (IM_DISP_Set_OSD_Reverse_Display — verifies patched layer-4 load!)

Only RTOS sleep/delay stubs (0x4d3033510 usleep, 0x4d3033660 msleep) are intercepted.
Zero camera or USB interaction.
"""

import struct
import sys
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_ARM,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import bf_hw_flip as hw

RTOS_DUMP = Path(
    "/Users/willy/Downloads/SIGMAfp_devkit_20260926/research/display/bf-write-primitive-20261104/live-rtos-dump.bin"
)
RTOS_BASE = 0x4D3000000
PAYLOAD_BASE = 0x447589000
STACK_BASE = 0x448000000
STACK_SIZE = 0x10000
SENTINEL_LR = 0x44759F000

MMIO_DISP_BASE = 0x16480000
MMIO_DISP_SIZE = 0x10000
RAM_GLOBALS_BASE = 0x4D7000000
RAM_GLOBALS_SIZE = 0x300000

STORAGE_CB_SLOT = 0x4D729BD00
STORAGE_CB_ORIG = 0x4D31254F0
RTOS_MIPI_CFG_GLOBAL = 0x4D702ABF0
OSD4_LOAD_INSN_ADDR = 0x4D308557C
OSD4_LOAD_ORIG_WORD = 0xB9400046
L2_ENTRY_4D30 = 0x4D71484C0
L2_ENTRY_4D32 = 0x4D71484C8
TOUCH_F0_ADDR = 0x4D3222908
TOUCH_FN_ADDR = 0x4D3222A30


def make_vm(rtos_bytes: bytes, blob: bytes, base_addr: int = PAYLOAD_BASE):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # Map RTOS code (16 MiB)
    mu.mem_map(RTOS_BASE, len(rtos_bytes))
    mu.mem_write(RTOS_BASE, rtos_bytes)

    # Map RAM globals (covers 0x4d702abf0, 0x4d71484c0, 0x4d729bd00)
    mu.mem_map(RAM_GLOBALS_BASE, RAM_GLOBALS_SIZE)

    # Map payload & stack & sentinel page
    mu.mem_map(PAYLOAD_BASE & ~0xFFF, 0x20000)
    mu.mem_write(base_addr, blob)
    mu.mem_map(STACK_BASE, STACK_SIZE)

    # Map display + MIPI-DSI MMIO (0x16480000..0x16490000)
    mu.mem_map(MMIO_DISP_BASE, MMIO_DISP_SIZE)

    # Seed realistic live camera state:
    # 1. Storage callback slot currently points to our payload (as when triggered)
    mu.mem_write(STORAGE_CB_SLOT, struct.pack("<Q", base_addr))
    # 2. L2 PTEs initially RO
    mu.mem_write(L2_ENTRY_4D30, struct.pack("<Q", 0x4D3000781))
    mu.mem_write(L2_ENTRY_4D32, struct.pack("<Q", 0x4D3200781))
    # 3. Live DWC MIPI-DSI in Video Mode (MODE_CFG=0, VID_MODE_CFG=0x3f02, CMD_PKT_STATUS empty=1, PHY ready)
    mu.mem_write(0x1648D034, struct.pack("<I", 0x00000000))
    mu.mem_write(0x1648D038, struct.pack("<I", 0x00003F02))
    mu.mem_write(0x1648D068, struct.pack("<I", 0x00000000))
    mu.mem_write(0x1648D074, struct.pack("<I", 0x00000001))  # gen_cmd_empty=1
    mu.mem_write(0x1648D094, struct.pack("<I", 0x00000001))  # phy_txrequestclkhs=1
    mu.mem_write(0x1648D0B0, struct.pack("<I", 0x00000A90))  # bits 4,7,9,11 set (PHY stop/lock)
    # 4. RTOS MIPI global struct (4 lanes=3, MODE_CFG=0, VID_MODE_CFG=0x3f02)
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x00, struct.pack("<I", 3))
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x0C, struct.pack("<I", 0))
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x10, struct.pack("<I", 0x00003F02))
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x28, struct.pack("<I", 0))
    # 5. OSD Layer 4 / 8 initially 0
    mu.mem_write(0x16486690, struct.pack("<I", 0))
    mu.mem_write(0x16487690, struct.pack("<I", 0))

    mmio_writes: list[tuple[int, int]] = []
    delays: list[tuple[str, int]] = []

    def on_write(_uc, _access, address, size, value, _user_data):
        if MMIO_DISP_BASE <= address < MMIO_DISP_BASE + MMIO_DISP_SIZE:
            mmio_writes.append((address, value & ((1 << (size * 8)) - 1)))

    def on_code(uc, address, _size, _user_data):
        # Intercept RTOS usleep (0x4d3033510), msleep (0x4d3033660), and TLBI/IC/DC sys ops
        if address == 0x4D3033510:
            delays.append(("us", uc.reg_read(UC_ARM64_REG_X0)))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return
        if address == 0x4D3033660:
            delays.append(("ms", uc.reg_read(UC_ARM64_REG_X0)))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return
        # Skip EL1 TLBI/IC/DC cache maintenance instructions (no-ops in Unicorn)
        word = struct.unpack("<I", uc.mem_read(address, 4))[0]
        if (word & 0xFFF80000) == 0xD5080000:
            uc.reg_write(UC_ARM64_REG_PC, address + 4)

    mu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    mu.hook_add(UC_HOOK_CODE, on_code)

    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    return mu, mmio_writes, delays


def run_case(rtos_bytes: bytes, cmd_bytes: bytes, base_addr: int = PAYLOAD_BASE):
    blob, res_off = hw.assemble_blob(base_addr, cmd_bytes)
    mu, mmio_writes, delays = make_vm(rtos_bytes, blob, base_addr=base_addr)
    mu.emu_start(base_addr, SENTINEL_LR)
    w0 = mu.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
    cb_after = struct.unpack("<Q", mu.mem_read(STORAGE_CB_SLOT, 8))[0]
    res_raw = bytes(mu.mem_read(base_addr + res_off, struct.calcsize(hw.RES_FMT)))
    res = hw.unpack_result(res_raw)
    assert w0 == 0, f"storage callback return must be 0, got {w0}"
    assert cb_after == STORAGE_CB_ORIG, f"callback not restored: {hex(cb_after)}"
    assert res["magic"] == "0x42464857", f"bad magic: {res['magic']}"
    return mu, res, mmio_writes, delays


def main() -> None:
    print("1. Compiling src/bf_hw_flip.c for Cortex-A53...")
    code = hw.compile_payload()
    print(f"   OK: {len(code)} bytes, zero undefined symbols.")

    rtos_bytes = RTOS_DUMP.read_bytes()

    print("2. Testing OP_DSI_DUMP (read-only)...")
    _, res, writes, _ = run_case(rtos_bytes, hw.pack_cmd(hw.OP_DSI_DUMP))
    assert res["rc"] == 0
    assert writes == [], f"read-only dump performed MMIO writes: {writes}"
    assert res["dsi_vid_mode_cfg"] == "0x00003f02"
    assert res["global_lanes"] == 3
    print("   OK: zero MMIO writes, exact state captured.")

    print("3. Testing OP_DCS_SHORT (dt=0x15, cmd=0x36, val=0x03, LP-in-video)...")
    _, res, writes, _ = run_case(
        rtos_bytes,
        hw.pack_cmd(
            hw.OP_DCS_SHORT,
            flags=hw.FLAG_USE_LP_IN_VID,
            dt=0x15,
            cmd=0x36,
            val=0x03,
        ),
    )
    assert res["rc"] == 0 and res["pkts_sent"] == 1
    # Verify VID_MODE_CFG set bit 15, GEN_HDR got 0x00033615, VID_MODE_CFG restored to 0x3f02
    hdr_writes = [v for a, v in writes if a == 0x1648D06C]
    pld_writes = [v for a, v in writes if a == 0x1648D070]
    vid_writes = [v for a, v in writes if a == 0x1648D038]
    assert hdr_writes == [0x00033615], f"unexpected GEN_HDR writes: {[hex(x) for x in hdr_writes]}"
    assert pld_writes == [], f"short packet should not write GEN_PLD_DATA: {pld_writes}"
    assert vid_writes == [0x0000BF02, 0x00003F02], f"VID_MODE_CFG toggle/restore mismatch: {[hex(x) for x in vid_writes]}"
    print("   OK: GEN_HDR=0x00033615 via real IM_MIPI_Packet_Transmission, VID_MODE_CFG restored.")

    print("4. Testing OP_DCS_LONG (dt=0x39, cmd=0x36, val=0xC0 via real 0x4d32217a0)...")
    _, res, writes, _ = run_case(
        rtos_bytes,
        hw.pack_cmd(
            hw.OP_DCS_LONG,
            flags=hw.FLAG_ALSO_SET_OSD4,
            dt=0x39,
            seq=bytes([2, 0x36, 0xC0]),
            osd4_val=0x1,
        ),
    )
    assert res["rc"] == 0 and res["pkts_sent"] == 1
    hdr_writes = [v for a, v in writes if a == 0x1648D06C]
    pld_writes = [v for a, v in writes if a == 0x1648D070]
    assert hdr_writes == [0x00000239], f"unexpected long GEN_HDR: {[hex(x) for x in hdr_writes]}"
    assert pld_writes == [0x0000C036], f"unexpected long GEN_PLD_DATA: {[hex(x) for x in pld_writes]}"
    assert res["osd4_after"] == "0x00000001"
    print("   OK: GEN_HDR=0x00000239, GEN_PLD_DATA=0x0000c036, OSD4=0x1.")

    print("5. Testing OP_DCS_HOLD (self-restoring 5s probe, 0x03 -> sleep -> 0x00)...")
    _, res, writes, delays = run_case(
        rtos_bytes,
        hw.pack_cmd(
            hw.OP_DCS_HOLD,
            flags=hw.FLAG_USE_SHORT_TX | hw.FLAG_ALSO_SET_OSD4,
            dt=0x15,
            cmd=0x36,
            val=0x03,
            restore_val=0x00,
            hold_ms=5000,
            osd4_val=0x1,
        ),
    )
    assert res["rc"] == 0 and res["pkts_sent"] == 2
    assert ("ms", 5000) in delays
    hdr_writes = [v for a, v in writes if a == 0x1648D06C]
    assert hdr_writes == [0x00033615, 0x00003615], f"expected apply+restore HDRs: {[hex(x) for x in hdr_writes]}"
    assert res["osd4_after"] == "0x00000000", "OSD4 was not restored after hold!"
    print("   OK: applied 0x03 + OSD4=0x1, slept 5000ms, restored 0x00 + OSD4=0x0.")

    print("6. Testing OP_OSD_LOCK (0x1) & verifying patched IM_DISP_Set_OSD_Reverse_Display...")
    mu, res, _, _ = run_case(rtos_bytes, hw.pack_cmd(hw.OP_OSD_LOCK, osd4_val=0x1))
    assert res["rc"] == 0
    assert res["osd4_after"] == "0x00000001"
    assert res["osd4_insn_after"] == "0x52800026", f"expected movz w6, #1: {res['osd4_insn_after']}"
    l2_val = struct.unpack("<Q", mu.mem_read(L2_ENTRY_4D30, 8))[0]
    assert l2_val == 0x4D3000781, f"L2 PTE not restored to RO: {hex(l2_val)}"
    # Now actually invoke real stock IM_DISP_Set_OSD_Reverse_Display(ch=1, layer=4|8, &zero)
    # and prove it writes 0x1 to BOTH layer 4 (0x16486690) and layer 8 (0x16487690)!
    zero_ptr = STACK_BASE + 0x100
    mu.mem_write(zero_ptr, struct.pack("<I", 0))
    mu.mem_write(0x16486690, struct.pack("<I", 0))
    mu.mem_write(0x16487690, struct.pack("<I", 0))
    mu.reg_write(UC_ARM64_REG_X0, 1)
    mu.reg_write(UC_ARM64_REG_X1, 4)
    mu.reg_write(UC_ARM64_REG_X2, zero_ptr)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(0x4D30854F0, SENTINEL_LR)
    mu.reg_write(UC_ARM64_REG_X0, 1)
    mu.reg_write(UC_ARM64_REG_X1, 8)
    mu.reg_write(UC_ARM64_REG_X2, zero_ptr)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(0x4D30854F0, SENTINEL_LR)
    osd4_live = struct.unpack("<I", mu.mem_read(0x16486690, 4))[0]
    osd8_live = struct.unpack("<I", mu.mem_read(0x16487690, 4))[0]
    assert osd4_live == 1 and osd8_live == 1, f"patched setter did not keep OSD4/8=1: got {osd4_live}, {osd8_live}"
    print("   OK: patched IM_DISP_Set_OSD_Reverse_Display kept BOTH OSD4=1 and OSD8=1 (L2 PTE back to RO).")

    print("7. Testing OP_OSD_RESTORE...")
    _, res, _, _ = run_case(rtos_bytes, hw.pack_cmd(hw.OP_OSD_RESTORE))
    assert res["rc"] == 0
    assert res["osd4_after"] == "0x00000000"
    assert res["osd4_insn_after"] == f"0x{OSD4_LOAD_ORIG_WORD:08x}"
    print("   OK: restored original instruction 0xb9400046 and cleared OSD4=0.")

    print("8. Testing unaligned heap base_addr (0x447589080) for ADRP safety...")
    _, res, writes, _ = run_case(
        rtos_bytes,
        hw.pack_cmd(hw.OP_DCS_SHORT, dt=0x15, cmd=0x36, val=0x03),
        base_addr=PAYLOAD_BASE + 0x80,
    )
    assert res["rc"] == 0 and res["pkts_sent"] == 1
    assert [v for a, v in writes if a == 0x1648D06C] == [0x00033615]
    print("   OK: unaligned heap base handled cleanly via dynamic 4 KiB alignment.")

    print("9. Testing atomic OP_APPLY_MODE (180-mirror + 180° touch inversion)...")
    mu, res, writes, _ = run_case(
        rtos_bytes,
        hw.pack_cmd(
            hw.OP_APPLY_MODE,
            flags=hw.FLAG_TOUCH_180,
            dt=0x29,
            cmd=0x36,
            val=0x01,
            osd4_val=0x1,
        ),
    )
    assert res["rc"] == 0 and res["pkts_sent"] == 1
    assert [v for a, v in writes if a == 0x1648D070] == [0x00000136]
    assert struct.unpack("<Q", mu.mem_read(L2_ENTRY_4D32, 8))[0] == 0x4D3200781
    # Execute patched touch coordinate conversion block directly (0x4d3222900..0x4d3222920)
    # Seed raw_x = 200 (0x0c8), raw_y = 100 (0x064)
    from unicorn.arm64_const import UC_ARM64_REG_X3, UC_ARM64_REG_X4
    out_buf = STACK_BASE + 0x200
    sp_base = STACK_BASE + 0x400
    mu.mem_write(sp_base + 0x5D, bytes([0xC8]))  # raw_x lo
    mu.mem_write(sp_base + 0x5F, bytes([0x64]))  # raw_y lo
    mu.reg_write(UC_ARM64_REG_SP, sp_base)
    mu.reg_write(UC_ARM64_REG_X2, out_buf)
    mu.reg_write(UC_ARM64_REG_X0, 0x000)         # raw_x hi << 8
    mu.reg_write(UC_ARM64_REG_X3, 0x000)         # raw_y hi << 8
    mu.emu_start(0x4D3222900, 0x4D3222920)
    tx, ty = struct.unpack("<HH", mu.mem_read(out_buf + 0x18, 4))
    assert (tx, ty) == (1080 - 200, 100), f"180° finger0 touch mismatch: got {(tx, ty)}"
    # Also test fingers 1..3 block (0x4d3222a28..0x4d3222a48) with raw_x = 0x321 (801), raw_y = 0x205 (517)
    mu.mem_write(sp_base + 0x5D, bytes([0x21]))
    mu.mem_write(sp_base + 0x5F, bytes([0x05]))
    mu.reg_write(UC_ARM64_REG_SP, sp_base)
    mu.reg_write(UC_ARM64_REG_X0, out_buf)
    mu.reg_write(UC_ARM64_REG_X2, 0x300)
    mu.reg_write(UC_ARM64_REG_X1, 0x200)
    mu.emu_start(0x4D3222A28, 0x4D3222A48)
    tx2, ty2 = struct.unpack("<HH", mu.mem_read(out_buf + 0x18, 4))
    assert (tx2, ty2) == (1080 - 801, 517), f"180° multi-finger touch mismatch: got {(tx2, ty2)}"
    print(f"   OK: finger0 {(200,100)}->{ (tx,ty) }, multi-finger {(801,517)}->{ (tx2,ty2) }, L2 PTE back to RO.")

    print("10. Testing atomic OP_APPLY_MODE restore (off) reverts touch bytes exactly...")
    orig_f0 = rtos_bytes[TOUCH_F0_ADDR - RTOS_BASE : TOUCH_F0_ADDR - RTOS_BASE + 20]
    orig_fn = rtos_bytes[TOUCH_FN_ADDR - RTOS_BASE : TOUCH_FN_ADDR - RTOS_BASE + 20]
    # Run restore directly in the ALREADY-PATCHED VM by reusing its state via fresh run_case on patched RTOS
    patched_rtos = bytes(mu.mem_read(RTOS_BASE, len(rtos_bytes)))
    mu2, res2, _, _ = run_case(
        patched_rtos,
        hw.pack_cmd(hw.OP_APPLY_MODE, flags=0, dt=0x29, cmd=0x36, val=0x00, osd4_val=0x0),
    )
    assert res2["rc"] == 0
    assert bytes(mu2.mem_read(TOUCH_F0_ADDR, 20)) == orig_f0
    assert bytes(mu2.mem_read(TOUCH_FN_ADDR, 20)) == orig_fn
    print("   OK: both finger0 and multi-finger touch patches reverted byte-for-byte.")

    print("\nALL 10 OFFLINE UNICORN VERIFICATION TESTS PASSED!")


if __name__ == "__main__":
    main()
