#include <stdint.h>
#include <stddef.h>

/*
 * SIGMA BF 1.04 hardware screen-flip payload (freestanding AArch64 / Cortex-A53).
 *
 * Executed in RTOS context via the volatile storage-callback slot (0x4d729bd00).
 * The entry trampoline restores 0x4d729bd00 = 0x4d31254f0 FIRST, before running
 * any action, so every run is single-shot and leaves no hook unless explicitly
 * requested (e.g. OSD Layer 4 relayout lock).
 *
 * Verified BF 1.04 addresses (live-rtos-dump.bin, VA 0x4d3000000):
 *   0x16486690  IM_DISP ch1 OSD Layer 4 GRREVDISP (bit 0 = H, bit 8 = V)
 *   0x16487690  IM_DISP ch1 OSD Layer 8 GRREVDISP
 *   0x1648d000  Synopsys DWC MIPI-DSI host controller base
 *   0x4d702abf0 RTOS global MIPI DPI/CMD config struct
 *   0x4d308e450 IM_MIPI_Packet_Transmission(u8 hdr_num, u8 pld_num, u32 *hdr, u32 *pld)
 *   0x4d32217a0 RTOS MIPI long-packet sender(u8 lp_mode, u32 lanes, mipi_pkt_t *pkts, u8 count)
 *   0x4d308557c IM_DISP_Set_OSD_Reverse_Display layer-4 load: ldr w6, [x2] (0xb9400046)
 *   0x4d71484c0 L2 page-table entry covering 0x4d3000000..0x4d31fffff
 */

#define STORAGE_CB_SLOT       0x4D729BD00ull
#define STORAGE_CB_ORIG       0x4D31254F0ull

#define DISP_CH1_OSD4_REV     0x16486690ull
#define DISP_CH1_OSD8_REV     0x16487690ull

#define DSI_BASE              0x1648D000ull
#define DSI_MODE_CFG          (DSI_BASE + 0x034ull)
#define DSI_VID_MODE_CFG      (DSI_BASE + 0x038ull)
#define DSI_CMD_MODE_CFG      (DSI_BASE + 0x068ull)
#define DSI_GEN_HDR           (DSI_BASE + 0x06Cull)
#define DSI_GEN_PLD_DATA      (DSI_BASE + 0x070ull)
#define DSI_CMD_PKT_STATUS    (DSI_BASE + 0x074ull)
#define DSI_LPCLK_CTRL        (DSI_BASE + 0x094ull)
#define DSI_PHY_STATUS        (DSI_BASE + 0x0B0ull)

#define RTOS_MIPI_CFG_GLOBAL  0x4D702ABF0ull
#define FN_IM_MIPI_PKT_TX     0x4D308E450ull
#define FN_RTOS_MIPI_SEND     0x4D32217A0ull
#define FN_RTOS_DELAY_MS      0x4D3033660ull

#define L2_ENTRY_4D30         0x4D71484C0ull
#define L2_DESC_4D30_RW       0x4D3000701ull
#define L2_DESC_4D30_RO       0x4D3000781ull
#define OSD8_LOAD_INSN_ADDR   0x4D3085558ull
#define OSD8_LOAD_ORIG_WORD   0xB9400042u /* ldr w2, [x2] */
#define OSD4_LOAD_INSN_ADDR   0x4D308557Cull
#define OSD4_LOAD_ORIG_WORD   0xB9400046u /* ldr w6, [x2] */

/* L2 block covering 0x4d3200000..0x4d33fffff (FT8719 touch decoder @ 0x4d32227c0) */
#define L2_ENTRY_4D32         0x4D71484C8ull
#define L2_DESC_4D32_RW       0x4D3200701ull
#define L2_DESC_4D32_RO       0x4D3200781ull
#define TOUCH_F0_ADDR         0x4D3222908ull /* 5 words: strh..sub */
#define TOUCH_FN_ADDR         0x4D3222A30ull /* 5 words: strh..sub */

/* Command opcodes placed in bf_cmd_t.op */
enum {
    OP_DSI_DUMP       = 1,
    OP_DCS_SHORT      = 2,  /* 1-param DCS/Generic short write via IM_MIPI_Packet_Transmission */
    OP_DCS_LONG       = 3,  /* Length-prefixed command sequence via 0x4d32217a0 */
    OP_DCS_HOLD       = 4,  /* Apply DCS short/long, sleep hold_ms, restore restore_val */
    OP_OSD_LOCK       = 5,  /* Patch layer-4/8 load in IM_DISP_Set_OSD_Reverse_Display + write reg */
    OP_OSD_RESTORE    = 6,  /* Restore original layer-4/8 load + clear reg to 0 */
    OP_APPLY_MODE     = 7,  /* Atomic 1-shot: panel DCS 0x36 + OSD4/8 lock + touch 180° patch */
};

/* Flags in bf_cmd_t.flags */
#define FLAG_USE_LP_IN_VID    (1u << 0) /* Temporarily set VID_MODE_CFG.lp_cmd_en (bit 15) */
#define FLAG_USE_SHORT_TX     (1u << 1) /* For OP_DCS_HOLD / OP_APPLY_MODE: use short write */
#define FLAG_ALSO_SET_OSD4    (1u << 2) /* Also write osd4_val to 0x16486690/7690 */
#define FLAG_USE_LP_CMD_MODE  (1u << 3) /* Pass lp_mode=1 to 0x4d32217a0 */
#define FLAG_TOUCH_180        (1u << 4) /* For OP_APPLY_MODE: invert touch X & Y 180° */

typedef struct {
    uint32_t vc;
    uint32_t dt;
    uint16_t len;
    uint16_t pad[3];
    const uint8_t *buf;
} mipi_pkt_t;

typedef struct {
    uint32_t op;
    uint32_t flags;
    uint32_t dt;           /* MIPI DSI data type: 0x05, 0x15, 0x29, 0x39 */
    uint32_t cmd;          /* Primary DCS command byte (e.g. 0x36) */
    uint32_t val;          /* Primary parameter byte (e.g. 0x03 or 0xC0) */
    uint32_t restore_val;  /* Restore parameter byte for OP_DCS_HOLD (e.g. 0x00) */
    uint32_t hold_ms;      /* Hold duration in ms for OP_DCS_HOLD */
    uint32_t osd4_val;     /* OSD Layer 4 value (0x0 = off, 0x1 = H-mirror, 0x101 = 180) */
    uint32_t seq_len;      /* Byte length of length-prefixed sequence in seq[] */
    uint32_t reserved;
    uint8_t  seq[128];     /* Sequence of [len, b0, b1, ...] packets for OP_DCS_LONG */
} bf_cmd_t;

typedef struct {
    uint32_t magic;        /* 0x42464857 ("BFHW") */
    int32_t  rc;           /* Return code of operation */
    uint32_t dsi_mode_cfg;
    uint32_t dsi_vid_mode_cfg;
    uint32_t dsi_cmd_mode_cfg;
    uint32_t dsi_cmd_pkt_status;
    uint32_t dsi_lpclk_ctrl;
    uint32_t dsi_phy_status;
    uint32_t osd4_before;
    uint32_t osd4_after;
    uint32_t osd8_before;
    uint32_t osd4_insn_after;
    uint32_t global_lanes;
    uint32_t global_mode_cfg;
    uint32_t global_cmd_cfg;
    uint32_t pkts_sent;
} bf_result_t;

typedef int (*fn_im_mipi_tx_t)(uint8_t hdr_num, uint8_t pld_num,
                               const uint32_t *hdr, const uint32_t *pld);
typedef int (*fn_rtos_mipi_send_t)(uint8_t lp_mode, uint32_t lanes,
                                   const mipi_pkt_t *pkts, uint8_t count);
typedef void (*fn_delay_ms_t)(uint32_t ms);

static inline uint32_t mmio_read32(uint64_t addr) {
    uint32_t v = *(volatile uint32_t *)(uintptr_t)addr;
    __asm__ volatile("dsb sy" ::: "memory");
    return v;
}

static inline void mmio_write32(uint64_t addr, uint32_t v) {
    *(volatile uint32_t *)(uintptr_t)addr = v;
    __asm__ volatile("dsb sy" ::: "memory");
}

static void capture_state(bf_result_t *res) {
    res->dsi_mode_cfg       = mmio_read32(DSI_MODE_CFG);
    res->dsi_vid_mode_cfg   = mmio_read32(DSI_VID_MODE_CFG);
    res->dsi_cmd_mode_cfg   = mmio_read32(DSI_CMD_MODE_CFG);
    res->dsi_cmd_pkt_status = mmio_read32(DSI_CMD_PKT_STATUS);
    res->dsi_lpclk_ctrl     = mmio_read32(DSI_LPCLK_CTRL);
    res->dsi_phy_status     = mmio_read32(DSI_PHY_STATUS);
    res->osd4_after         = mmio_read32(DISP_CH1_OSD4_REV);
    res->osd8_before        = mmio_read32(DISP_CH1_OSD8_REV);
    res->osd4_insn_after    = *(volatile uint32_t *)(uintptr_t)OSD4_LOAD_INSN_ADDR;
    res->global_lanes       = *(volatile uint32_t *)(uintptr_t)(RTOS_MIPI_CFG_GLOBAL + 0x00u);
    res->global_mode_cfg    = *(volatile uint32_t *)(uintptr_t)(RTOS_MIPI_CFG_GLOBAL + 0x0Cu);
    res->global_cmd_cfg     = *(volatile uint32_t *)(uintptr_t)(RTOS_MIPI_CFG_GLOBAL + 0x28u);
}

/*
 * Send a single MIPI-DSI short packet (dt=0x05 DCS 0-param, dt=0x15 DCS 1-param,
 * dt=0x13/0x23 Generic) via IM_MIPI_Packet_Transmission (0x4d308e450).
 *
 * Note: IM_MIPI_Packet_Transmission rejects payload==NULL even when pld_num==0,
 * so we always pass a valid non-null dummy stack pointer.
 */
static int send_short_pkt(uint32_t dt, uint32_t cmd, uint32_t param, uint32_t flags) {
    fn_im_mipi_tx_t tx = (fn_im_mipi_tx_t)(uintptr_t)FN_IM_MIPI_PKT_TX;
    uint32_t saved_vid = mmio_read32(DSI_VID_MODE_CFG);
    uint32_t saved_cmd = mmio_read32(DSI_CMD_MODE_CFG);
    int lp_toggled = 0;

    if (flags & FLAG_USE_LP_IN_VID) {
        /* Set VID_MODE_CFG.lp_cmd_en (bit 15) and CMD_MODE_CFG LP bits for DCS/Generic */
        mmio_write32(DSI_VID_MODE_CFG, saved_vid | (1u << 15));
        mmio_write32(DSI_CMD_MODE_CFG, saved_cmd | 0x000F4700u);
        lp_toggled = 1;
    }

    uint32_t hdr = (dt & 0x3Fu) | ((cmd & 0xFFu) << 8) | ((param & 0xFFu) << 16);
    uint32_t dummy_pld = 0;
    int rc = tx(1u, 0u, &hdr, &dummy_pld);

    if (lp_toggled) {
        mmio_write32(DSI_CMD_MODE_CFG, saved_cmd);
        mmio_write32(DSI_VID_MODE_CFG, saved_vid);
    }
    return rc;
}

/*
 * Send one MIPI-DSI long packet (dt=0x29 Generic Long Write or dt=0x39 DCS Long Write)
 * using Sigma's live RTOS helper at 0x4d32217a0.
 */
static int send_long_pkt(uint32_t dt, const uint8_t *buf, uint16_t len, uint32_t flags) {
    fn_rtos_mipi_send_t send_fn = (fn_rtos_mipi_send_t)(uintptr_t)FN_RTOS_MIPI_SEND;
    uint32_t saved_vid = mmio_read32(DSI_VID_MODE_CFG);
    uint32_t saved_cmd = mmio_read32(DSI_CMD_MODE_CFG);
    uint32_t *g_vid = (uint32_t *)(uintptr_t)(RTOS_MIPI_CFG_GLOBAL + 0x10u);
    uint32_t saved_g_vid = *g_vid;
    int lp_toggled = 0;

    if (flags & FLAG_USE_LP_IN_VID) {
        *g_vid = saved_g_vid | (1u << 15);
        mmio_write32(DSI_VID_MODE_CFG, saved_vid | (1u << 15));
        mmio_write32(DSI_CMD_MODE_CFG, saved_cmd | 0x000F4700u);
        lp_toggled = 1;
    }

    mipi_pkt_t pkt;
    pkt.vc = 0u;
    pkt.dt = dt;
    pkt.len = len;
    pkt.pad[0] = 0;
    pkt.pad[1] = 0;
    pkt.pad[2] = 0;
    pkt.buf = buf;

    uint8_t lp_mode = (flags & FLAG_USE_LP_CMD_MODE) ? 1u : 0u;
    uint32_t lanes = *(volatile uint32_t *)(uintptr_t)RTOS_MIPI_CFG_GLOBAL;
    if (lanes > 3u) {
        lanes = 3u;
    }

    int rc = send_fn(lp_mode, lanes, &pkt, 1u);

    if (lp_toggled) {
        *g_vid = saved_g_vid;
        mmio_write32(DSI_CMD_MODE_CFG, saved_cmd);
        mmio_write32(DSI_VID_MODE_CFG, saved_vid);
    }
    return rc;
}

/*
 * Patch both OSD layer value loads inside IM_DISP_Set_OSD_Reverse_Display:
 *   layer 4 (UI text/icons) @ 0x4d308557c: ldr w6, [x2] (0xb9400046)
 *   layer 8 (highlight box) @ 0x4d3085558: ldr w2, [x2] (0xb9400042)
 */
static void patch_osd_load_words(uint32_t word_l4, uint32_t word_l8) {
    volatile uint64_t *l2 = (volatile uint64_t *)(uintptr_t)L2_ENTRY_4D30;
    volatile uint32_t *insn4 = (volatile uint32_t *)(uintptr_t)OSD4_LOAD_INSN_ADDR;
    volatile uint32_t *insn8 = (volatile uint32_t *)(uintptr_t)OSD8_LOAD_INSN_ADDR;

    *l2 = L2_DESC_4D30_RW;
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");

    *insn4 = word_l4;
    *insn8 = word_l8;
    __asm__ volatile(
        "dc cvau, %0\n\tdc cvau, %1\n\tdsb ish\n\tic ialluis\n\tdsb ish\n\tisb"
        :: "r"(insn4), "r"(insn8) : "memory"
    );

    *l2 = L2_DESC_4D30_RO;
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
}

/*
 * In-place 180° touch inversion inside FT8719 touch decoder 0x4d32227c0.
 * Stock computes:  x = raw_x,          y = 0x2aa - raw_y
 * 180° computes:   x = 0x438 - raw_x,  y = raw_y
 * Fits in the exact same 5-word slots for both finger 0 and fingers 1..3.
 */
static void patch_touch_180(int enable) {
    static const uint32_t f0_orig[5] = {
        0x79003040u, /* strh w0, [x2, #0x18] */
        0x39417FE0u, /* ldrb w0, [sp, #0x5f] */
        0x2A000063u, /* orr  w3, w3, w0      */
        0x52805540u, /* mov  w0, #0x2aa      */
        0x4B030003u, /* sub  w3, w0, w3      */
    };
    static const uint32_t f0_flip[5] = {
        0x52808704u, /* mov  w4, #0x438      */
        0x4B000080u, /* sub  w0, w4, w0      */
        0x79003040u, /* strh w0, [x2, #0x18] */
        0x39417FE0u, /* ldrb w0, [sp, #0x5f] */
        0x2A000063u, /* orr  w3, w3, w0      */
    };
    static const uint32_t fn_orig[5] = {
        0x79003002u, /* strh w2, [x0, #0x18] */
        0x39417FE2u, /* ldrb w2, [sp, #0x5f] */
        0x2A020021u, /* orr  w1, w1, w2      */
        0x52805542u, /* mov  w2, #0x2aa      */
        0x4B010041u, /* sub  w1, w2, w1      */
    };
    static const uint32_t fn_flip[5] = {
        0x52808703u, /* mov  w3, #0x438      */
        0x4B020062u, /* sub  w2, w3, w2      */
        0x79003002u, /* strh w2, [x0, #0x18] */
        0x39417FE2u, /* ldrb w2, [sp, #0x5f] */
        0x2A020021u, /* orr  w1, w1, w2      */
    };

    volatile uint64_t *l2 = (volatile uint64_t *)(uintptr_t)L2_ENTRY_4D32;
    volatile uint32_t *p0 = (volatile uint32_t *)(uintptr_t)TOUCH_F0_ADDR;
    volatile uint32_t *pn = (volatile uint32_t *)(uintptr_t)TOUCH_FN_ADDR;
    const uint32_t *s0 = enable ? f0_flip : f0_orig;
    const uint32_t *sn = enable ? fn_flip : fn_orig;

    *l2 = L2_DESC_4D32_RW;
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");

    for (size_t i = 0; i < 5; ++i) {
        p0[i] = s0[i];
        pn[i] = sn[i];
    }
    for (size_t i = 0; i < 5; ++i) {
        uintptr_t a0 = (uintptr_t)&p0[i];
        uintptr_t an = (uintptr_t)&pn[i];
        __asm__ volatile("dc cvau, %0\n\tdc cvau, %1" :: "r"(a0), "r"(an) : "memory");
    }
    __asm__ volatile("dsb ish\n\tic ialluis\n\tdsb ish\n\tisb" ::: "memory");

    *l2 = L2_DESC_4D32_RO;
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
}

/*
 * Main entry called from the storage-callback trampoline.
 * MUST be at offset 0 of .text (placed in .text.entry).
 *
 * Arguments from trampoline:
 *   x0 = pointer to bf_cmd_t
 *   x1 = pointer to bf_result_t
 */
__attribute__((section(".text.entry"), noinline))
int bf_hw_flip_entry(const bf_cmd_t *cmd, bf_result_t *res) {
    /* 1. Always restore original storage write callback first. */
    *(volatile uint64_t *)(uintptr_t)STORAGE_CB_SLOT = STORAGE_CB_ORIG;
    __asm__ volatile("dsb sy" ::: "memory");

    res->magic = 0x42464857u;
    res->rc = 0;
    res->pkts_sent = 0;
    res->osd4_before = mmio_read32(DISP_CH1_OSD4_REV);

    switch (cmd->op) {
    case OP_DSI_DUMP:
        res->rc = 0;
        break;

    case OP_DCS_SHORT:
        res->rc = send_short_pkt(cmd->dt, cmd->cmd, cmd->val, cmd->flags);
        res->pkts_sent = 1u;
        if (cmd->flags & FLAG_ALSO_SET_OSD4) {
            mmio_write32(DISP_CH1_OSD4_REV, cmd->osd4_val);
            mmio_write32(DISP_CH1_OSD8_REV, cmd->osd4_val);
        }
        break;

    case OP_DCS_LONG: {
        uint32_t off = 0;
        uint32_t limit = cmd->seq_len;
        if (limit > sizeof(cmd->seq)) {
            limit = sizeof(cmd->seq);
        }
        int rc = 0;
        while (off < limit) {
            uint8_t plen = cmd->seq[off];
            if (plen == 0u || off + 1u + plen > limit) {
                rc = -2;
                break;
            }
            rc = send_long_pkt(cmd->dt, &cmd->seq[off + 1u], plen, cmd->flags);
            res->pkts_sent += 1u;
            if (rc != 0) {
                break;
            }
            off += 1u + (uint32_t)plen;
        }
        res->rc = rc;
        if (rc == 0 && (cmd->flags & FLAG_ALSO_SET_OSD4)) {
            mmio_write32(DISP_CH1_OSD4_REV, cmd->osd4_val);
            mmio_write32(DISP_CH1_OSD8_REV, cmd->osd4_val);
        }
        break;
    }

    case OP_DCS_HOLD: {
        fn_delay_ms_t delay_ms = (fn_delay_ms_t)(uintptr_t)FN_RTOS_DELAY_MS;
        uint32_t osd8_orig = mmio_read32(DISP_CH1_OSD8_REV);
        uint8_t pair[2];
        int rc;

        if (cmd->flags & FLAG_USE_SHORT_TX) {
            rc = send_short_pkt(cmd->dt, cmd->cmd, cmd->val, cmd->flags);
        } else {
            pair[0] = (uint8_t)(cmd->cmd & 0xFFu);
            pair[1] = (uint8_t)(cmd->val & 0xFFu);
            rc = send_long_pkt(cmd->dt, pair, 2u, cmd->flags);
        }
        res->pkts_sent = 1u;

        if (rc == 0) {
            if (cmd->flags & FLAG_ALSO_SET_OSD4) {
                mmio_write32(DISP_CH1_OSD4_REV, cmd->osd4_val);
                mmio_write32(DISP_CH1_OSD8_REV, cmd->osd4_val);
            }
            if (cmd->hold_ms > 0u) {
                delay_ms(cmd->hold_ms);
            }
            if (cmd->flags & FLAG_ALSO_SET_OSD4) {
                mmio_write32(DISP_CH1_OSD4_REV, res->osd4_before);
                mmio_write32(DISP_CH1_OSD8_REV, osd8_orig);
            }
            if (cmd->flags & FLAG_USE_SHORT_TX) {
                rc = send_short_pkt(cmd->dt, cmd->cmd, cmd->restore_val, cmd->flags);
            } else {
                pair[0] = (uint8_t)(cmd->cmd & 0xFFu);
                pair[1] = (uint8_t)(cmd->restore_val & 0xFFu);
                rc = send_long_pkt(cmd->dt, pair, 2u, cmd->flags);
            }
            res->pkts_sent += 1u;
        }
        res->rc = rc;
        break;
    }

    case OP_OSD_LOCK: {
        uint32_t imm16 = cmd->osd4_val & 0x101u;
        uint32_t movz_w6 = 0x52800006u | (imm16 << 5);
        uint32_t movz_w2 = 0x52800002u | (imm16 << 5);
        patch_osd_load_words(movz_w6, movz_w2);
        mmio_write32(DISP_CH1_OSD4_REV, imm16);
        mmio_write32(DISP_CH1_OSD8_REV, imm16);
        res->rc = 0;
        break;
    }

    case OP_OSD_RESTORE:
        patch_osd_load_words(OSD4_LOAD_ORIG_WORD, OSD8_LOAD_ORIG_WORD);
        mmio_write32(DISP_CH1_OSD4_REV, 0u);
        mmio_write32(DISP_CH1_OSD8_REV, 0u);
        res->rc = 0;
        break;

    case OP_APPLY_MODE: {
        uint32_t imm16 = cmd->osd4_val & 0x101u;
        uint8_t pair[2];
        int rc;

        /* 1. Lock or restore OSD Layer 4 & 8 relayout path */
        if (imm16 != 0u) {
            uint32_t movz_w6 = 0x52800006u | (imm16 << 5);
            uint32_t movz_w2 = 0x52800002u | (imm16 << 5);
            patch_osd_load_words(movz_w6, movz_w2);
        } else {
            patch_osd_load_words(OSD4_LOAD_ORIG_WORD, OSD8_LOAD_ORIG_WORD);
        }
        mmio_write32(DISP_CH1_OSD4_REV, imm16);
        mmio_write32(DISP_CH1_OSD8_REV, imm16);

        /* 2. Apply or restore 180° touch inversion */
        patch_touch_180((cmd->flags & FLAG_TOUCH_180) != 0u);

        /* 3. Send FT8719 DCS 0x36 panel scan-direction command */
        if (cmd->flags & FLAG_USE_SHORT_TX) {
            rc = send_short_pkt(cmd->dt, cmd->cmd, cmd->val, cmd->flags);
        } else {
            pair[0] = (uint8_t)(cmd->cmd & 0xFFu);
            pair[1] = (uint8_t)(cmd->val & 0xFFu);
            rc = send_long_pkt(cmd->dt, pair, 2u, cmd->flags);
        }
        res->pkts_sent = 1u;
        res->rc = rc;
        break;
    }

    default:
        res->rc = -1;
        break;
    }

    capture_state(res);
    return 0;
}
