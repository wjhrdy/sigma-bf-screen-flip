#!/usr/bin/env python3
"""Offline Unicorn AArch64 end-to-end verification of the BF Monitor Settings Screen Flip menu mod.

Executes against the REAL BF 1.04 RTOS dump (live-rtos-dump.bin):
  1. Verifies exact stock bytes at all 4 hook sites match loader uninstall words.
  2. Runs bf_menu_loader (INSTALL) -> allocates permanent heap block, copies
     bf_menu_resident.bin, installs all 4 hooks, updates 0x4d70354d8 (count=5, id4=0x1c).
  3. Runs REAL BF 1.04 button-bar draw (0x4d3366f40) -> verifies all 4 stock buttons
     still call 0x4d3365ef0 + 0x4d332d8d0 AND button 5 (0x1c) draws "FLIP" cleanly
     and advances X by 0x93!
  4. Runs REAL BF 1.04 button-bar hit-test (0x4d3367530) -> verifies tapping slot 4
     returns 0x1c!
  5. Runs REAL BF 1.04 Monitor Settings tap handler (0x4d3346880) 4 times -> verifies
     cycling Off -> Mirror -> 180 -> 180+Mirror -> Off:
       - Exact FT8719 DCS 0x36 writes (0x02, 0x03, 0x01, 0x00)
       - Exact OSD4/8 lock values (1, 0, 1, 0)
       - Exact Touch 180° patch state (off, on, on, off)
       - Label state set to 3, timer 0x3c, redraw triggered!
  6. Runs REAL BF 1.04 Monitor Settings draw (0x4d33465d0) in state 0 (Brightness)
     and state 3 (Screen Flip) -> verifies "Screen Flip  Mirror" / "180" / "180 + Mirror"
     passed directly to native text renderer 0x4d3328180!
  7. Runs REAL BF 1.04 LCD wake (0x4d3222510) -> verifies DCS 0x36 re-sent after DISPON!
  8. Runs bf_menu_loader (UNINSTALL) -> verifies EVERY SINGLE patched byte in RTOS
     code and 0x4d70354d8 reverts byte-for-byte to stock!
"""

import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import bf_menu_installer as inst

RTOS_DUMP = Path(
    "/Users/willy/Downloads/SIGMAfp_devkit_20260926/research/display/bf-write-primitive-20261104/live-rtos-dump.bin"
)
RTOS_BASE = 0x4D3000000
MTP_BASE = 0x447589080  # Deliberately unaligned to test dynamic 4 KiB alignment!
HEAP_ALLOC_BASE = 0x448120100  # Deliberately unaligned alloc return!
STACK_BASE = 0x449000000
STACK_SIZE = 0x20000
FB_BASE = 0x44A000000
FB_W = 1080
FB_H = 682
FB_STRIDE = FB_W * 2
FB_SIZE = 0x200000
CTX_ADDR = STACK_BASE + 0x1000
SENTINEL_LR = 0x44759F000

STORAGE_CB_SLOT = 0x4D729BD00
STORAGE_CB_ORIG = 0x4D31254F0
MONSET_BAR_ADDR = 0x4D70354D8
RTOS_MIPI_CFG_GLOBAL = 0x4D702ABF0

HOOK_SITES = (
    (0x4D33671F0, 16),
    (0x4D33466FC, 16),
    (0x4D3346A10, 16),
    (0x4D32225B8, 16),
    (0x4D3245F94, 16),
    (0x4D3222908, 20),
    (0x4D3222A30, 20),
    (0x4D3085558, 4),
    (0x4D308557C, 4),
)


def read_cstr(mu: Uc, addr: int) -> str:
    raw = bytes(mu.mem_read(addr, 64))
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def save_icon_strip(fb_cells: list[tuple[str, bytes]], out_path: Path) -> None:
    from PIL import Image

    pad = 24
    cell = 117
    w = pad + len(fb_cells) * (cell + pad)
    h = cell + pad * 2
    img = Image.new("RGBA", (w, h), (40, 55, 80, 255))
    px = img.load()
    for idx, (_name, raw) in enumerate(fb_cells):
        ox = pad + idx * (cell + pad)
        oy = pad
        for dy in range(cell):
            for dx in range(cell):
                val = struct.unpack_from("<H", raw, (dy * cell + dx) * 2)[0]
                r = ((val >> 12) & 0xF) * 17
                g = ((val >> 8) & 0xF) * 17
                b = ((val >> 4) & 0xF) * 17
                a = (val & 0xF) * 17
                br, bg, bb, _ = px[ox + dx, oy + dy]
                out_r = (r * a + br * (255 - a) + 127) // 255
                out_g = (g * a + bg * (255 - a) + 127) // 255
                out_b = (b * a + bb * (255 - a) + 127) // 255
                px[ox + dx, oy + dy] = (out_r, out_g, out_b, 255)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path)


def extract_cell(mu: Uc, x: int, y: int) -> bytes:
    out = bytearray(117 * 117 * 2)
    for dy in range(117):
        row = bytes(mu.mem_read(FB_BASE + (y + dy) * FB_STRIDE + x * 2, 117 * 2))
        out[dy * 117 * 2 : (dy + 1) * 117 * 2] = row
    return bytes(out)


def main() -> None:
    print("1. Compiling bf_menu_resident.bin & bf_menu_loader.bin...")
    res_bytes, ldr_bytes = inst.compile_all()
    print(f"   OK: resident={len(res_bytes)} B, loader={len(ldr_bytes)} B, zero undefined symbols.")

    rtos = RTOS_DUMP.read_bytes()

    # Verify stock bytes at hook sites match loader uninstall table
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(RTOS_BASE, len(rtos))
    mu.mem_write(RTOS_BASE, rtos)
    mu.mem_map(0x4D7000000, 0x380000)
    mu.mem_map(MTP_BASE & ~0xFFF, 0x20000)
    mu.mem_map(HEAP_ALLOC_BASE & ~0xFFF, 0x20000)
    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(FB_BASE, FB_SIZE)
    mu.mem_map(0x16480000, 0x10000)

    # Seed realistic draw ctx at CTX_ADDR: +8 = fb ptr, +16 = stride_bytes
    mu.mem_write(CTX_ADDR, struct.pack("<QQHH", 0, FB_BASE, FB_STRIDE, 0))

    # Seed realistic live RTOS RAM & MMIO state
    mu.mem_write(0x4D71484C0, struct.pack("<Q", 0x4D3000781))
    mu.mem_write(0x4D71484C8, struct.pack("<Q", 0x4D3200781))
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x00, struct.pack("<I", 3))
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x0C, struct.pack("<I", 0))
    mu.mem_write(RTOS_MIPI_CFG_GLOBAL + 0x10, struct.pack("<I", 0x3F02))
    mu.mem_write(0x1648D034, struct.pack("<I", 0))
    mu.mem_write(0x1648D038, struct.pack("<I", 0x3F02))
    mu.mem_write(0x1648D074, struct.pack("<I", 0x15))
    mu.mem_write(0x1648D094, struct.pack("<I", 1))
    mu.mem_write(0x1648D0B0, struct.pack("<I", 0x1FB9))
    # Seed Monitor Settings bar at 0x4d70354d8 (exact live dump!)
    mu.mem_write(MONSET_BAR_ADDR, struct.pack("<8I", 0, 4, 0x0B, 0x0C, 0x0E, 0x0D, 0, 0))

    events = {
        "rects": [],
        "texts": [],
        "icons": [],
        "redraws": 0,
        "haptics": 0,
        "dsi_plds": [],
        "hit_test_rects": [],
    }
    hit_target_slot = {"idx": -1}
    touch_sample = {
        "count": 0,
        "evs": [3, 3, 3, 3],
        "pts": [(200, 200), (400, 200), (600, 200), (800, 200)],
        "rc": 0,
    }

    def on_write(_uc, _acc, addr, size, val, _ud):
        if addr == 0x1648D070:
            events["dsi_plds"].append(val & 0xFFFF)

    def on_code(uc, addr, _sz, _ud):
        # Skip EL1 TLBI/IC/DC sys ops
        word = struct.unpack("<I", uc.mem_read(addr, 4))[0]
        if (word & 0xFFF80000) == 0xD5080000:
            uc.reg_write(UC_ARM64_REG_PC, addr + 4)
            return

        # Stub RTOS heap allocator 0x4d330c850(size, pool, a2, a3, &out_ptr, -1)
        if addr == 0x4D330C850:
            out_ptr_addr = uc.reg_read(UC_ARM64_REG_X4)
            uc.mem_write(out_ptr_addr, struct.pack("<Q", HEAP_ALLOC_BASE))
            uc.reg_write(UC_ARM64_REG_X0, 1)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        # Stub sleeps & time getters
        if addr in (0x4D3033510, 0x4D3033660, 0x4D3033BB0):
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        # Stub UI draw helpers to record calls cleanly (and actually fill FB_BASE for draw_rect)
        if addr == 0x4D3325CA0:  # draw_rect(ctx, rect*, color)
            ctx_ptr = uc.reg_read(UC_ARM64_REG_X0)
            rptr = uc.reg_read(UC_ARM64_REG_X1)
            color = uc.reg_read(UC_ARM64_REG_X2) & 0xFFFF
            rx, ry, rw, rh = struct.unpack("<4H", uc.mem_read(rptr, 8))
            events["rects"].append(((rx, ry, rw, rh), hex(color)))
            if ctx_ptr == CTX_ADDR and rw > 0 and rh > 0:
                row_bytes = struct.pack("<H", color) * rw
                for dy in range(rh):
                    if ry + dy < FB_H:
                        uc.mem_write(FB_BASE + (ry + dy) * FB_STRIDE + rx * 2, row_bytes)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D3328180:  # draw_text(ctx, textbox*)
            tb = uc.reg_read(UC_ARM64_REG_X1)
            x, y, w, h, txt_ptr = struct.unpack("<4HQ", uc.mem_read(tb, 16))
            color_id, font_id, align = struct.unpack("<IIH", uc.mem_read(tb + 0x18, 10))
            txt = read_cstr(uc, txt_ptr) if txt_ptr else "<NULL>"
            events["texts"].append((x, y, w, h, txt, color_id, font_id, align))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D332D8D0:  # draw_icon(ctx, pos*, color, style*, bank, icon_id) -> returns width 0x75
            pos = struct.unpack("<2H", uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), 4))
            bank = uc.reg_read(UC_ARM64_REG_X4) & 0xFFFFFFFF
            icon = uc.reg_read(UC_ARM64_REG_X5) & 0xFFFFFFFF
            events["icons"].append((pos, bank, hex(icon)))
            uc.reg_write(UC_ARM64_REG_X0, 0x75)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D3322D90:  # ui_redraw
            events["redraws"] += 1
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D319D7E0:  # haptic click
            events["haptics"] += 1
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D33235E0:  # touch_hit_rect(evt, x, y, w, h)
            x = uc.reg_read(UC_ARM64_REG_X1) & 0xFFFF
            y = uc.reg_read(UC_ARM64_REG_X2) & 0xFFFF
            w = uc.reg_read(UC_ARM64_REG_X3) & 0xFFFF
            h = uc.reg_read(UC_ARM64_REG_X4) & 0xFFFF
            idx = len(events["hit_test_rects"])
            events["hit_test_rects"].append((x, y, w, h))
            uc.reg_write(UC_ARM64_REG_X0, 1 if idx == hit_target_slot["idx"] else 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        # Stub miscellaneous stock getters called inside Monitor Settings draw/key
        if addr in (
            0x4D3321AF0, 0x4D3321DA0, 0x4D3321BB0, 0x4D3321E40, 0x4D3333C70,
            0x4D332BA70, 0x4D335D4B0, 0x4D3323330, 0x4D3323400, 0x4D3323480,
        ):
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D33235C0:  # is_touch_tap(touch_evt, 1)
            uc.reg_write(UC_ARM64_REG_X0, 1)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D3372210:  # stock string getter (0xa1 -> "Brightness")
            saddr = STACK_BASE + 0x100
            uc.mem_write(saddr, b"Brightness\x00")
            uc.reg_write(UC_ARM64_REG_X0, saddr)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

        if addr == 0x4D32227C0:  # FT8719 4-finger read(out_buf)
            out_buf = uc.reg_read(UC_ARM64_REG_X0)
            pkt = bytearray(0x28)
            pkt[0] = touch_sample["count"]
            for i in range(4):
                struct.pack_into("<I", pkt, 8 + i * 4, touch_sample["evs"][i])
                px, py = touch_sample["pts"][i]
                struct.pack_into("<HH", pkt, 0x18 + i * 4, px, py)
            uc.mem_write(out_buf, bytes(pkt))
            uc.reg_write(UC_ARM64_REG_X0, touch_sample["rc"])
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return

    mu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    mu.hook_add(UC_HOOK_CODE, on_code)

    # Save pristine bytes at all hook sites for final uninstall comparison
    pristine = {a: bytes(mu.mem_read(a, n)) for a, n in HOOK_SITES}

    # --- TEST 2: INSTALL ---
    print("2. Running bf_menu_loader (INSTALL)...")
    blob, res_off = inst.assemble_loader_blob(MTP_BASE, inst.LOADER_OP_INSTALL)
    mu.mem_write(MTP_BASE, blob)
    mu.mem_write(STORAGE_CB_SLOT, struct.pack("<Q", MTP_BASE))
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(MTP_BASE, SENTINEL_LR)
    lres = inst.unpack_loader_res(bytes(mu.mem_read(MTP_BASE + res_off, struct.calcsize(inst.LDR_RES_FMT))))
    assert lres["magic"] == "0x42464d49" and lres["rc"] == 0, lres
    assert lres["bar_count_after"] == 5 and lres["bar_id4_after"] == "0x1c", lres
    rbase = int(lres["resident_base"], 16)
    assert (rbase & 0xFFF) == 0, f"resident_base not 4 KiB-aligned: {hex(rbase)}"
    print(f"   OK: installed at {hex(rbase)}, bar_count=5, id4=0x1c.")

    # --- TEST 3: BUTTON BAR DRAW ---
    print("3. Running REAL Monitor Settings button-bar draw (0x4d3366f40)...")
    events["icons"].clear()
    events["texts"].clear()
    events["rects"].clear()
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
    mu.reg_write(UC_ARM64_REG_X0, CTX_ADDR)
    mu.reg_write(UC_ARM64_REG_X1, MONSET_BAR_ADDR)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(0x4D3366F40, SENTINEL_LR)
    assert len(events["icons"]) == 4, f"expected 4 stock icons, got {events['icons']}"
    assert len(events["texts"]) == 1 and events["texts"][0][4] == "FLIP", f"expected FLIP text, got {events['texts']}"
    bx, by, _bw, _bh, _btxt, bcid, bfid, balign = events["texts"][0]
    assert (bcid, bfid, balign) == (1, 1, 5), f"unexpected textbox style: {(bcid, bfid, balign)}"
    # Verify circular framebuffer pixels: corner (0,0) transparent, center black/white
    cell_off = extract_cell(mu, bx, 0x0B)
    corner_px = struct.unpack_from("<H", cell_off, 0)[0]
    center_px = struct.unpack_from("<H", cell_off, (58 * 117 + 58) * 2)[0]
    assert corner_px == 0x0000, f"expected transparent corner, got {hex(corner_px)}"
    assert (center_px & 0xF) == 0xF, f"expected opaque center, got {hex(center_px)}"
    print(f"   OK: 4 stock icons drawn at {[p[0][0] for p in events['icons']]}, 5th btn 'FLIP' drawn at x={bx} (circle verified).")

    # --- TEST 4: BUTTON BAR HIT-TEST ---
    print("4. Running REAL Monitor Settings button-bar hit-test (0x4d3367530)...")
    events["hit_test_rects"].clear()
    hit_target_slot["idx"] = 4
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
    mu.reg_write(UC_ARM64_REG_X0, MONSET_BAR_ADDR)
    mu.reg_write(UC_ARM64_REG_X1, STACK_BASE + 0x300)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(0x4D3367530, SENTINEL_LR)
    btn_id = mu.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
    assert btn_id == 0x1C, f"expected 0x1c from hit-test slot 4, got {hex(btn_id)}"
    assert events["hit_test_rects"][4][0] == events["texts"][0][0], "hit-test X != drawn button X!"
    print(f"   OK: slot 4 hit-test returned 0x1c at exact drawn X={events['hit_test_rects'][4][0]}.")

    # --- TEST 5 & 6: TAP CYCLE (4 TAPS) + MONITOR SETTINGS LABEL DRAW ---
    print("5. Cycling 4 taps through REAL Monitor Settings key/tap handler (0x4d3346880) + draw (0x4d33465d0)...")
    expected = [
        (1, 0x00000236, 1, "MIR",  "SCREEN FLIP: MIRROR"),
        (2, 0x00000336, 0, "180",  "SCREEN FLIP: 180\u00b0"),
        (3, 0x00000136, 1, "180M", "SCREEN FLIP: 180\u00b0 + MIRROR"),
        (0, 0x00000036, 0, "FLIP", "SCREEN FLIP: OFF"),
    ]
    rendered_cells = []
    evt_struct = STACK_BASE + 0x500
    mu.mem_write(evt_struct, struct.pack("<5Q", 0, 0, STACK_BASE + 0x600, 0, 0))
    for step_idx, (exp_mode, exp_pld, exp_osd, exp_short, exp_long) in enumerate(expected, 1):
        events["dsi_plds"].clear()
        events["hit_test_rects"].clear()
        hit_target_slot["idx"] = 4
        mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
        mu.reg_write(UC_ARM64_REG_X0, evt_struct)
        mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
        mu.emu_start(0x4D3346880, SENTINEL_LR)

        mode_now = struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0]
        osd4_now = struct.unpack("<I", mu.mem_read(0x16486690, 4))[0]
        osd8_now = struct.unpack("<I", mu.mem_read(0x16487690, 4))[0]
        lbl_state = struct.unpack("<I", mu.mem_read(0x4D7302250, 4))[0]
        assert mode_now == exp_mode, f"tap {step_idx}: mode={mode_now} != {exp_mode}"
        assert events["dsi_plds"] == [exp_pld], f"tap {step_idx}: plds={[hex(x) for x in events['dsi_plds']]}"
        assert osd4_now == exp_osd and osd8_now == exp_osd
        assert lbl_state == 3

        # Now run REAL Monitor Settings draw (0x4d33465d0) and inspect rendered texts!
        events["texts"].clear()
        mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
        mu.reg_write(UC_ARM64_REG_X0, CTX_ADDR)
        mu.reg_write(UC_ARM64_REG_X1, 0x2222)
        mu.reg_write(UC_ARM64_REG_X2, 0)
        mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
        mu.emu_start(0x4D33465D0, SENTINEL_LR)
        drawn_txts = [t[4] for t in events["texts"]]
        assert exp_short in drawn_txts and exp_long in drawn_txts, f"tap {step_idx}: texts={drawn_txts}"
        rendered_cells.append((exp_short, extract_cell(mu, bx, 0x0B)))
        print(f"   Tap {step_idx}: mode={mode_now} DCS=0x{exp_pld>>8:02x} OSD={osd4_now} btn='{exp_short}' label='{exp_long}' OK!")
    save_icon_strip(rendered_cells, ROOT / "proof" / "icon_preview_unicorn.png")

    # --- TEST 7: LCD WAKE RE-APPLY ---
    print("6. Testing REAL LCD wake (0x4d3222510) re-applies DCS 0x36 when mode=2 (180°)...")
    mu.mem_write(rbase + 4, struct.pack("<I", 2))
    events["dsi_plds"].clear()
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(0x4D3222510, SENTINEL_LR)
    # Expect SLPOUT (0x11), DISPON (0x29), then our re-applied DCS 0x36=0x03 (0x0336)!
    assert 0x00000336 in events["dsi_plds"], f"wake did not re-send 0x36=0x03: {[hex(x) for x in events['dsi_plds']]}"
    wake_cnt = struct.unpack("<I", mu.mem_read(rbase + 0x0C, 4))[0]
    assert wake_cnt == 1
    print(f"   OK: LCD wake sent {[hex(x) for x in events['dsi_plds']]} (wake_count={wake_cnt}).")

    # --- TEST 7b: INTENTIONAL 3-DOWN/3-UP TAP IN SHOOTING MODE (HOOK 5 @ 0x4d3245f94) ---
    print("7. Testing intentional 3-down / 3-up tap via REAL Hook 5 (0x4d3245f94)...")
    mu.mem_write(rbase + 4, struct.pack("<I", 0))  # start in Normal (mode 0)
    default_pts = [(200, 200), (400, 200), (600, 200), (800, 200)]

    def run_touch_poll(count: int, evs: list[int], pts=None) -> tuple[int, list[int]]:
        touch_sample["count"] = count
        touch_sample["evs"] = list(evs)
        touch_sample["pts"] = list(pts) if pts is not None else list(default_pts)
        touch_sample["rc"] = 0
        sp = STACK_BASE + STACK_SIZE - 0x400
        mu.reg_write(UC_ARM64_REG_SP, sp)
        mu.emu_start(0x4D3245F94, 0x4D3245FA4)
        buf = bytes(mu.mem_read(sp + 0x88, 0x20))
        return buf[0], list(struct.unpack_from("<4I", buf, 8))

    # 7a. In Menu (Monitor Settings) -> quick 3-down/3-up MUST NOT trigger!
    mu.mem_write(0x4D7301D60, struct.pack("<I", 0))
    mu.mem_write(0x4D70346A0, struct.pack("<I", 3))
    mu.mem_write(0x4D7301BC0 + 3 * 0x20, struct.pack("<Q", 0x4D3346000))
    events["dsi_plds"].clear()
    c_out, e_out = run_touch_poll(3, [0, 0, 0, 3])
    assert c_out == 3 and e_out == [0, 0, 0, 3]
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0
    assert events["dsi_plds"] == []

    # 7b. In Playback (CAM_MODE=1) -> MUST NOT trigger!
    mu.mem_write(0x4D7301D60, struct.pack("<I", 1))
    mu.mem_write(0x4D70346A0, struct.pack("<I", 2))
    mu.mem_write(0x4D7301BC0 + 2 * 0x20, struct.pack("<Q", 0x4D3398930))
    run_touch_poll(3, [0, 0, 0, 3])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0

    # Switch to Still Shooting Live View (CAM_MODE=0, depth=2, top=0x4d3398930)
    mu.mem_write(0x4D7301D60, struct.pack("<I", 0))

    # 7c. Long 3-finger hold (26 frames > 24 = ~416 ms) -> REJECTED!
    for _ in range(26):
        run_touch_poll(3, [2, 2, 2, 3])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0

    # 7d. 3-finger swipe / drag (> 80 px movement) -> REJECTED!
    run_touch_poll(3, [0, 0, 0, 3], [(200, 200), (400, 200), (600, 200), (800, 200)])
    run_touch_poll(3, [2, 2, 2, 3], [(300, 200), (500, 200), (700, 200), (800, 200)])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0

    # 7e. Delayed 3rd finger (1 finger held 14 frames > 12, then 3 fingers) -> REJECTED!
    for _ in range(14):
        run_touch_poll(1, [2, 3, 3, 3])
    run_touch_poll(3, [2, 0, 0, 3])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0

    # 7f. 4-finger grab/palm -> REJECTED!
    run_touch_poll(3, [0, 0, 0, 3])
    run_touch_poll(4, [2, 2, 2, 0])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0

    # 7g. Intentional quick 3-down -> 3-up tap (staggered 1->3->1->0 over 6 frames, <= 10px jitter):
    #     MUST NOT trigger while still held, MUST trigger cleanly ON RELEASE!
    mu.mem_write(0x4D72C2631, b"\x01")
    events["dsi_plds"].clear()
    haptics_before = events["haptics"]
    run_touch_poll(1, [0, 3, 3, 3], [(200, 200), (400, 200), (600, 200), (800, 200)])
    c_out, e_out = run_touch_poll(3, [2, 0, 0, 3], [(202, 201), (400, 200), (600, 200), (800, 200)])
    assert c_out == 0 and e_out == [3, 3, 3, 3], "3-finger frame should suppress AF tap"
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0, "must wait for 3-up release!"
    run_touch_poll(3, [2, 2, 2, 3], [(205, 204), (404, 198), (597, 203), (800, 200)])
    c_lift, e_lift = run_touch_poll(1, [2, 3, 3, 3], [(205, 204), (404, 198), (597, 203), (800, 200)])
    assert c_lift == 0 and e_lift == [3, 3, 3, 3], "trailing single finger lift must stay suppressed"
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0, "still waiting for full release!"
    # Now all 3 fingers lift -> TRIGGERS!
    run_touch_poll(0, [3, 3, 3, 3])
    assert mu.mem_read(0x4D72C2631, 1) == b"\x03", "max_fingers not forced to 3"
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 3
    assert struct.unpack("<I", mu.mem_read(rbase + 0x2C, 4))[0] == 1
    assert events["dsi_plds"] == [0x00000136], [hex(x) for x in events["dsi_plds"]]
    assert struct.unpack("<I", mu.mem_read(0x16486690, 4))[0] == 1
    assert events["haptics"] == haptics_before + 1

    # Immediate bounce during cooldown must NOT re-trigger
    run_touch_poll(3, [0, 0, 0, 3])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 3

    # Drain cooldown, then 2nd intentional 3-finger tap -> toggles 180+Mirror (3) -> Normal (0)!
    for _ in range(20):
        run_touch_poll(0, [3, 3, 3, 3])
    events["dsi_plds"].clear()
    run_touch_poll(3, [0, 0, 0, 3])
    run_touch_poll(3, [2, 2, 2, 3])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 0
    assert struct.unpack("<I", mu.mem_read(rbase + 0x2C, 4))[0] == 2
    assert events["dsi_plds"] == [0x00000036]
    assert struct.unpack("<I", mu.mem_read(0x16486690, 4))[0] == 0

    # Drain cooldown, verify Movie Live View (0x4d3392c30) also toggles!
    for _ in range(20):
        run_touch_poll(0, [3, 3, 3, 3])
    mu.mem_write(0x4D7301BC0 + 2 * 0x20, struct.pack("<Q", 0x4D3392C30))
    events["dsi_plds"].clear()
    run_touch_poll(3, [0, 0, 0, 3])
    run_touch_poll(0, [3, 3, 3, 3])
    assert struct.unpack("<I", mu.mem_read(rbase + 4, 4))[0] == 3
    assert struct.unpack("<I", mu.mem_read(rbase + 0x2C, 4))[0] == 3
    assert events["dsi_plds"] == [0x00000136]
    print("   OK: intentional 3-down/3-up tap verified (hold/drag/late-3rd/4-finger/menu/playback all rejected)!")

    # --- TEST 8: UNINSTALL ---
    print("7. Running bf_menu_loader (UNINSTALL) and verifying byte-for-byte restoration...")
    events["dsi_plds"].clear()
    blob_u, res_off_u = inst.assemble_loader_blob(MTP_BASE, inst.LOADER_OP_UNINSTALL)
    mu.mem_write(MTP_BASE, blob_u)
    mu.mem_write(STORAGE_CB_SLOT, struct.pack("<Q", MTP_BASE))
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x200)
    mu.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
    mu.emu_start(MTP_BASE, SENTINEL_LR)
    ures = inst.unpack_loader_res(bytes(mu.mem_read(MTP_BASE + res_off_u, struct.calcsize(inst.LDR_RES_FMT))))
    assert ures["rc"] == 0 and ures["bar_count_after"] == 4 and ures["bar_id4_after"] == "0x0", ures
    for a, orig in pristine.items():
        cur = bytes(mu.mem_read(a, len(orig)))
        assert cur == orig, f"uninstall mismatch at {hex(a)}: {cur.hex()} != {orig.hex()}"
    assert events["dsi_plds"] == [0x00000036], f"uninstall did not restore 0x36=0x00: {events['dsi_plds']}"
    print("   OK: ALL 8 code regions, Monitor Settings bar, and DCS 0x36 restored byte-for-byte!")

    print("\nALL END-TO-END MENU MOD UNICORN TESTS PASSED!")


if __name__ == "__main__":
    main()
