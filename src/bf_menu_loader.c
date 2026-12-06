#include <stdint.h>
#include <stddef.h>

/*
 * Single-shot installer / uninstaller for the SIGMA BF 1.04 Monitor Settings
 * "Screen Flip" resident menu module.
 *
 * Runs via the volatile storage callback slot (0x4d729bd00), immediately
 * restores 0x4d729bd00 = 0x4d31254f0, and performs:
 *   OP_INSTALL:
 *     1. Allocates a permanent 16 KiB executable RTOS heap block via
 *        0x4d330c850(0x4000, 0x400000000, 0, 0, &ptr, -1) (or reuses existing).
 *     2. Copies the 4 KiB-aligned resident module image into the allocated block
 *        and flushes D-cache / invalidates I-cache.
 *     3. Patches the 4 hook sites in L2 block 0x4d3200000..0x4d33fffff:
 *          - 0x4d33671f0 (button bar draw)
 *          - 0x4d33466fc (Monitor Settings label draw)
 *          - 0x4d3346a10 (Monitor Settings tap dispatch)
 *          - 0x4d32225b8 (LCD wake DISPON re-apply)
 *     4. Adds button 0x1c to Monitor Settings bar (0x4d70354f0 = 0x1c,
 *        0x4d70354dc = 5).
 *   OP_UNINSTALL:
 *     1. Restores Monitor Settings bar (0x4d70354dc = 4, 0x4d70354f0 = 0).
 *     2. Restores all 4 hook sites + touch 180° patch + OSD4/8 patch + DCS 0x36=0.
 */

#define STORAGE_CB_SLOT       0x4D729BD00ull
#define STORAGE_CB_ORIG       0x4D31254F0ull
#define FN_RTOS_HEAP_ALLOC    0x4D330C850ull
#define FN_RTOS_MIPI_SEND     0x4D32217A0ull
#define RTOS_MIPI_CFG_GLOBAL  0x4D702ABF0ull

#define DISP_CH1_OSD4_REV     0x16486690ull
#define DISP_CH1_OSD8_REV     0x16487690ull
#define MONSET_BAR_COUNT      0x4D70354DCull
#define MONSET_BAR_ID4        0x4D70354F0ull
#define MONSET_LABEL_STATE    0x4D7302250ull

#define L2_ENTRY_4D30         0x4D71484C0ull
#define L2_DESC_4D30_RW       0x4D3000701ull
#define L2_DESC_4D30_RO       0x4D3000781ull
#define OSD8_LOAD_INSN_ADDR   0x4D3085558ull
#define OSD8_LOAD_ORIG_WORD   0xB9400042u
#define OSD4_LOAD_INSN_ADDR   0x4D308557Cull
#define OSD4_LOAD_ORIG_WORD   0xB9400046u

#define L2_ENTRY_4D32         0x4D71484C8ull
#define L2_DESC_4D32_RW       0x4D3200701ull
#define L2_DESC_4D32_RO       0x4D3200781ull

#define HOOK_BAR_ADDR         0x4D33671F0ull
#define HOOK_LBL_ADDR         0x4D33466FCull
#define HOOK_TAP_ADDR         0x4D3346A10ull
#define HOOK_WAKE_ADDR        0x4D32225B8ull
#define HOOK_TOUCH_ADDR       0x4D3245F94ull
#define TOUCH_F0_ADDR         0x4D3222908ull
#define TOUCH_FN_ADDR         0x4D3222A30ull

enum {
    LOADER_OP_INSTALL   = 1,
    LOADER_OP_UNINSTALL = 2,
};

typedef struct {
    uint32_t op;
    uint32_t res_size;
    uint64_t res_src_addr;    /* Address of compiled bf_menu_resident.bin in MTP buf */
    uint64_t existing_alloc;  /* Optional: reuse previous alloc (0 = allocate fresh) */
} loader_cmd_t;

typedef struct {
    uint32_t magic;           /* 0x42464D49 ("BFMI") */
    int32_t  rc;
    uint64_t alloc_raw;
    uint64_t resident_base;   /* 4 KiB-aligned resident module base */
    uint32_t bar_count_after;
    uint32_t bar_id4_after;
} loader_res_t;

typedef struct {
    uint32_t magic;
    uint32_t flip_mode;
    uint32_t tap_count;
    uint32_t wake_count;
    int32_t  last_rc;
    uint32_t hook_bar_off;
    uint32_t hook_lbl_off;
    uint32_t hook_tap_off;
    uint32_t hook_wake_off;
    uint32_t hook_touch_off;
} res_hdr_t;

typedef struct {
    uint32_t vc;
    uint32_t dt;
    uint16_t len;
    uint16_t pad[3];
    const uint8_t *buf;
} mipi_pkt_t;

typedef uint32_t (*fn_heap_alloc_t)(uint64_t size, uint64_t pool, uint32_t a2,
                                    uint32_t a3, uint64_t *out_ptr, int32_t a5);
typedef int (*fn_rtos_mipi_send_t)(uint8_t lp_mode, uint32_t lanes,
                                   const mipi_pkt_t *pkts, uint8_t count);

static void write_trampoline(uint64_t site, uint64_t target) {
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)site;
    p[0] = 0x58000050u; /* ldr x16, #8 */
    p[1] = 0xD61F0200u; /* br  x16     */
    p[2] = (uint32_t)(target & 0xFFFFFFFFu);
    p[3] = (uint32_t)(target >> 32);
    for (size_t i = 0; i < 4; ++i) {
        uintptr_t a = (uintptr_t)&p[i];
        __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    }
}

static void write_words(uint64_t site, const uint32_t *words, size_t n) {
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)site;
    for (size_t i = 0; i < n; ++i) {
        p[i] = words[i];
        uintptr_t a = (uintptr_t)&p[i];
        __asm__ volatile("dc cvau, %0" :: "r"(a) : "memory");
    }
}

static void flush_code_range(uint64_t base, uint32_t size) {
    uintptr_t p = (uintptr_t)base & ~63ull;
    uintptr_t end = (uintptr_t)base + size;
    for (; p < end; p += 64) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish\n\tic ialluis\n\tdsb ish\n\tisb" ::: "memory");
}

__attribute__((section(".text.entry"), noinline))
int bf_menu_loader_entry(const loader_cmd_t *cmd, loader_res_t *res) {
    /* 1. Always restore storage callback immediately */
    *(volatile uint64_t *)(uintptr_t)STORAGE_CB_SLOT = STORAGE_CB_ORIG;
    __asm__ volatile("dsb sy" ::: "memory");

    res->magic = 0x42464D49u;
    res->rc = 0;
    res->alloc_raw = 0;
    res->resident_base = 0;

    if (cmd->op == LOADER_OP_INSTALL) {
        uint64_t raw = cmd->existing_alloc;
        if (raw == 0u) {
            fn_heap_alloc_t alloc_fn = (fn_heap_alloc_t)(uintptr_t)FN_RTOS_HEAP_ALLOC;
            uint64_t out_ptr = 0;
            uint32_t ok = alloc_fn(0x4000ull, 0x400000000ull, 0u, 0u, &out_ptr, -1);
            if ((ok & 0xFFu) == 0u || out_ptr == 0u) {
                res->rc = -10;
                return 0;
            }
            raw = out_ptr;
        }
        res->alloc_raw = raw;

        /* 4 KiB-align resident base inside the 16 KiB allocation */
        uint64_t rbase = (raw + 0xFFFull) & ~0xFFFull;
        if (cmd->res_size == 0u || cmd->res_size > 0x3000u) {
            res->rc = -11;
            return 0;
        }
        res->resident_base = rbase;

        /* Copy resident binary and make it visible to I-cache */
        const uint8_t *src = (const uint8_t *)(uintptr_t)cmd->res_src_addr;
        uint8_t *dst = (uint8_t *)(uintptr_t)rbase;
        for (uint32_t i = 0; i < cmd->res_size; ++i) {
            dst[i] = src[i];
        }
        flush_code_range(rbase, cmd->res_size);

        const res_hdr_t *hdr = (const res_hdr_t *)(uintptr_t)rbase;
        if (hdr->magic != 0x4D464642u) {
            res->rc = -12;
            return 0;
        }

        /* Patch all 5 hooks atomically inside L2 block 0x4d3200000..0x4d33fffff */
        volatile uint64_t *l2 = (volatile uint64_t *)(uintptr_t)L2_ENTRY_4D32;
        *l2 = L2_DESC_4D32_RW;
        __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");

        write_trampoline(HOOK_BAR_ADDR,   rbase + hdr->hook_bar_off);
        write_trampoline(HOOK_LBL_ADDR,   rbase + hdr->hook_lbl_off);
        write_trampoline(HOOK_TAP_ADDR,   rbase + hdr->hook_tap_off);
        write_trampoline(HOOK_WAKE_ADDR,  rbase + hdr->hook_wake_off);
        write_trampoline(HOOK_TOUCH_ADDR, rbase + hdr->hook_touch_off);

        __asm__ volatile("dsb ish\n\tic ialluis\n\tdsb ish\n\tisb" ::: "memory");
        *l2 = L2_DESC_4D32_RO;
        __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");

        /* Add button 0x1c to Monitor Settings bar */
        *(volatile uint32_t *)(uintptr_t)MONSET_BAR_ID4 = 0x1Cu;
        __asm__ volatile("dsb sy" ::: "memory");
        *(volatile uint32_t *)(uintptr_t)MONSET_BAR_COUNT = 5u;
        __asm__ volatile("dsb sy" ::: "memory");

        res->bar_count_after = *(volatile uint32_t *)(uintptr_t)MONSET_BAR_COUNT;
        res->bar_id4_after   = *(volatile uint32_t *)(uintptr_t)MONSET_BAR_ID4;
        res->rc = 0;
        return 0;
    }

    if (cmd->op == LOADER_OP_UNINSTALL) {
        static const uint32_t orig_bar[4]   = { 0x910123E1u, 0x97FFFB3Fu, 0x394137E0u, 0xB9404BE5u };
        static const uint32_t orig_lbl[4]   = { 0x52801420u, 0x9400AEC4u, 0xF9002FE0u, 0xF90043FFu };
        static const uint32_t orig_tap[4]   = { 0x7100301Fu, 0x54000AC0u, 0x540009EDu, 0x7100341Fu };
        static const uint32_t orig_wake[4]  = { 0x97FFFC7Au, 0x2A0003F3u, 0x350001C0u, 0x2A1303E0u };
        static const uint32_t orig_touch[4] = { 0x910223E0u, 0x97FF720Au, 0x35FFFDA0u, 0x9101C3E0u };
        static const uint32_t orig_f0[5]    = { 0x79003040u, 0x39417FE0u, 0x2A000063u, 0x52805540u, 0x4B030003u };
        static const uint32_t orig_fn[5]    = { 0x79003002u, 0x39417FE2u, 0x2A020021u, 0x52805542u, 0x4B010041u };

        /* 1. Remove 5th button first so GUI never dispatches 0x1c while unhooking */
        *(volatile uint32_t *)(uintptr_t)MONSET_BAR_COUNT = 4u;
        *(volatile uint32_t *)(uintptr_t)MONSET_BAR_ID4 = 0u;
        if (*(volatile uint32_t *)(uintptr_t)MONSET_LABEL_STATE == 3u) {
            *(volatile uint32_t *)(uintptr_t)MONSET_LABEL_STATE = 0u;
        }
        __asm__ volatile("dsb sy" ::: "memory");

        /* 2. Restore all L2_4D32 hooks + touch decoder */
        volatile uint64_t *l2_32 = (volatile uint64_t *)(uintptr_t)L2_ENTRY_4D32;
        *l2_32 = L2_DESC_4D32_RW;
        __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
        write_words(HOOK_BAR_ADDR,   orig_bar,   4);
        write_words(HOOK_LBL_ADDR,   orig_lbl,   4);
        write_words(HOOK_TAP_ADDR,   orig_tap,   4);
        write_words(HOOK_WAKE_ADDR,  orig_wake,  4);
        write_words(HOOK_TOUCH_ADDR, orig_touch, 4);
        write_words(TOUCH_F0_ADDR,   orig_f0,    5);
        write_words(TOUCH_FN_ADDR,   orig_fn,    5);
        __asm__ volatile("dsb ish\n\tic ialluis\n\tdsb ish\n\tisb" ::: "memory");
        *l2_32 = L2_DESC_4D32_RO;
        __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");

        /* 3. Restore OSD Layer 4/8 setter & registers */
        volatile uint64_t *l2_30 = (volatile uint64_t *)(uintptr_t)L2_ENTRY_4D30;
        volatile uint32_t *i4 = (volatile uint32_t *)(uintptr_t)OSD4_LOAD_INSN_ADDR;
        volatile uint32_t *i8 = (volatile uint32_t *)(uintptr_t)OSD8_LOAD_INSN_ADDR;
        *l2_30 = L2_DESC_4D30_RW;
        __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
        *i4 = OSD4_LOAD_ORIG_WORD;
        *i8 = OSD8_LOAD_ORIG_WORD;
        __asm__ volatile("dc cvau, %0\n\tdc cvau, %1\n\tdsb ish\n\tic ialluis\n\tdsb ish\n\tisb"
                         :: "r"(i4), "r"(i8) : "memory");
        *l2_30 = L2_DESC_4D30_RO;
        __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
        *(volatile uint32_t *)(uintptr_t)DISP_CH1_OSD4_REV = 0u;
        *(volatile uint32_t *)(uintptr_t)DISP_CH1_OSD8_REV = 0u;
        __asm__ volatile("dsb sy" ::: "memory");

        /* 4. Restore FT8719 DCS 0x36 = 0x00 */
        fn_rtos_mipi_send_t send_fn = (fn_rtos_mipi_send_t)(uintptr_t)FN_RTOS_MIPI_SEND;
        uint8_t pair[2] = { 0x36u, 0x00u };
        mipi_pkt_t pkt = { 0u, 0x29u, 2u, {0, 0, 0}, pair };
        uint32_t lanes = *(volatile uint32_t *)(uintptr_t)RTOS_MIPI_CFG_GLOBAL;
        if (lanes > 3u) lanes = 3u;
        res->rc = send_fn(0u, lanes, &pkt, 1u);

        res->bar_count_after = *(volatile uint32_t *)(uintptr_t)MONSET_BAR_COUNT;
        res->bar_id4_after   = *(volatile uint32_t *)(uintptr_t)MONSET_BAR_ID4;
        return 0;
    }

    res->rc = -1;
    return 0;
}
