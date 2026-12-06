#include <stdint.h>
#include <stddef.h>

/*
 * SIGMA BF 1.04 resident Monitor Settings "Screen Flip" menu logic (C).
 *
 * All external RTOS addresses are constants; all internal references are
 * PC-relative (compiled with -fPIE, placed at a 4 KiB-aligned permanent
 * heap block allocated via 0x4d330c850).
 */

#define DISP_CH1_OSD4_REV     0x16486690ull
#define DISP_CH1_OSD8_REV     0x16487690ull
#define RTOS_MIPI_CFG_GLOBAL  0x4D702ABF0ull
#define FN_RTOS_MIPI_SEND     0x4D32217A0ull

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
#define TOUCH_F0_ADDR         0x4D3222908ull
#define TOUCH_FN_ADDR         0x4D3222A30ull

/* Monitor Settings UI globals & RTOS draw helpers */
#define MONSET_LABEL_STATE    0x4D7302250ull /* 0=Bright, 1=Auto, 2=Outdoor, 3=Flip */
#define MONSET_TIMER_ADDR     0x4D7302260ull /* 0x3c frames */
#define MONSET_REDRAW_DESC    0x4D3563D70ull /* { 0x4d33465d0, 0x4d3346040, 0 } */
#define FN_UI_DRAW_RECT       0x4D3325CA0ull /* (ctx, rect_u16x4*, argb_color) */
#define FN_UI_DRAW_TEXT       0x4D3328180ull /* (ctx, textbox_t*) */
#define FN_UI_REDRAW          0x4D3322D90ull /* (desc*, 0, 0) */
#define FN_HAPTIC_CLICK       0x4D319D7E0ull /* (mode) - subtle BF button click */

/* Shooting Live View & Touch gesture globals (verified on BF 1.04) */
#define CAM_MODE_GLOBAL           0x4D7301D60ull /* 0 = Shooting, 1 = Playback, 2 = Other */
#define UI_STACK_DEPTH            0x4D70346A0ull /* Active UI_Hierarchy index (1..11) */
#define UI_STACK_ENTRIES          0x4D7301BC0ull /* Array of 32-byte screen descriptors */
#define SCREEN_LV_STILL           0x4D3398930ull /* Still shooting Live View */
#define SCREEN_LV_MOVIE           0x4D3392C30ull /* Movie shooting Live View */
#define SCREEN_LV_BASE            0x4D338E070ull /* Live View base screen */
#define TOUCH_SESSION_MAX_FINGERS 0x4D72C2631ull /* u8 max_fingers in touch_session @ 0x4d72c2618 */

typedef struct {
    uint32_t magic;
    uint32_t flip_mode;      /* 0=Off, 1=Mirror, 2=180, 3=180+Mirror */
    uint32_t tap_count;
    uint32_t wake_count;
    int32_t  last_rc;
    uint32_t hook_bar_off;
    uint32_t hook_lbl_off;
    uint32_t hook_tap_off;
    uint32_t hook_wake_off;
    uint32_t hook_touch_off;
    uint32_t gesture_enable; /* 1 = 3-finger tap enabled in shooting Live View */
    uint32_t gesture_count;
    uint32_t touch_streak;
    uint32_t touch_latched;
    uint32_t touch_cooldown;
    uint32_t reserved0;
} bf_res_state_t;

extern bf_res_state_t g_flip_state;

typedef struct {
    uint32_t vc;
    uint32_t dt;
    uint16_t len;
    uint16_t pad[3];
    const uint8_t *buf;
} mipi_pkt_t;

typedef struct {
    uint16_t x;
    uint16_t y;
    uint16_t w;
    uint16_t h;
} ui_rect_t;

/* Exact 40-byte textbox struct used by 0x4d3328180 (verified against 0x4d33465f0) */
typedef struct {
    uint16_t x;           /* +0x00 */
    uint16_t y;           /* +0x02 */
    uint16_t w;           /* +0x04 */
    uint16_t h;           /* +0x06 */
    const char *text;     /* +0x08 */
    uint64_t reserved0;   /* +0x10 (u16 cached_width = 0 -> auto-measure) */
    uint32_t color_id;    /* +0x18: 1=white (0xFFFF), 0xB=dark gray (0x666F) */
    uint32_t font_id;     /* +0x1c: 1=24px (A-Z,0-9), 5=54px (A-Z,0-9,+-:deg) */
    uint16_t align;       /* +0x20: bit0=H-center, bit2=V-center -> 5=center */
    uint16_t kerning;     /* +0x22 */
    uint32_t pad;         /* +0x24 */
} ui_textbox_t;

typedef int  (*fn_rtos_mipi_send_t)(uint8_t lp_mode, uint32_t lanes,
                                    const mipi_pkt_t *pkts, uint8_t count);
typedef void (*fn_ui_draw_rect_t)(void *ctx, const ui_rect_t *r, uint32_t color);
typedef void (*fn_ui_draw_text_t)(void *ctx, const ui_textbox_t *tb);
typedef void (*fn_ui_redraw_t)(const void *desc, uint64_t a1, uint32_t a2);
typedef void (*fn_haptic_t)(uint32_t mode);

static inline void mmio_write32(uint64_t addr, uint32_t v) {
    *(volatile uint32_t *)(uintptr_t)addr = v;
    __asm__ volatile("dsb sy" ::: "memory");
}

static int send_dcs36(uint8_t val) {
    fn_rtos_mipi_send_t send_fn = (fn_rtos_mipi_send_t)(uintptr_t)FN_RTOS_MIPI_SEND;
    uint8_t pair[2];
    pair[0] = 0x36u;
    pair[1] = val;

    mipi_pkt_t pkt;
    pkt.vc = 0u;
    pkt.dt = 0x29u; /* Live-verified native HS Generic Long Write */
    pkt.len = 2u;
    pkt.pad[0] = 0;
    pkt.pad[1] = 0;
    pkt.pad[2] = 0;
    pkt.buf = pair;

    uint32_t lanes = *(volatile uint32_t *)(uintptr_t)RTOS_MIPI_CFG_GLOBAL;
    if (lanes > 3u) {
        lanes = 3u;
    }
    return send_fn(0u, lanes, &pkt, 1u);
}

static void patch_osd_lock(uint32_t osd_val) {
    volatile uint64_t *l2 = (volatile uint64_t *)(uintptr_t)L2_ENTRY_4D30;
    volatile uint32_t *i4 = (volatile uint32_t *)(uintptr_t)OSD4_LOAD_INSN_ADDR;
    volatile uint32_t *i8 = (volatile uint32_t *)(uintptr_t)OSD8_LOAD_INSN_ADDR;
    uint32_t w4 = osd_val ? (0x52800006u | ((osd_val & 0x101u) << 5)) : OSD4_LOAD_ORIG_WORD;
    uint32_t w8 = osd_val ? (0x52800002u | ((osd_val & 0x101u) << 5)) : OSD8_LOAD_ORIG_WORD;

    *l2 = L2_DESC_4D30_RW;
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");
    *i4 = w4;
    *i8 = w8;
    __asm__ volatile("dc cvau, %0\n\tdc cvau, %1\n\tdsb ish\n\tic ialluis\n\tdsb ish\n\tisb"
                     :: "r"(i4), "r"(i8) : "memory");
    *l2 = L2_DESC_4D30_RO;
    __asm__ volatile("tlbi vmalle1\n\tdsb sy\n\tisb" ::: "memory");

    mmio_write32(DISP_CH1_OSD4_REV, osd_val);
    mmio_write32(DISP_CH1_OSD8_REV, osd_val);
}

static void patch_touch_180(int enable) {
    static const uint32_t f0_orig[5] = {
        0x79003040u, 0x39417FE0u, 0x2A000063u, 0x52805540u, 0x4B030003u,
    };
    static const uint32_t f0_flip[5] = {
        0x52808704u, 0x4B000080u, 0x79003040u, 0x39417FE0u, 0x2A000063u,
    };
    static const uint32_t fn_orig[5] = {
        0x79003002u, 0x39417FE2u, 0x2A020021u, 0x52805542u, 0x4B010041u,
    };
    static const uint32_t fn_flip[5] = {
        0x52808703u, 0x4B020062u, 0x79003002u, 0x39417FE2u, 0x2A020021u,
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

static uint8_t dcs_for_mode(uint32_t mode) {
    /* 0=Off(0x00), 1=Mirror(0x02), 2=180(0x03), 3=180+Mirror(0x01) */
    switch (mode & 3u) {
    case 1u:  return 0x02u;
    case 2u:  return 0x03u;
    case 3u:  return 0x01u;
    default:  return 0x00u;
    }
}

static void apply_mode(uint32_t mode) {
    uint32_t m = mode & 3u;
    uint32_t osd_val = (m == 1u || m == 3u) ? 1u : 0u;
    int touch_180 = (m == 2u || m == 3u) ? 1 : 0;

    patch_osd_lock(osd_val);
    patch_touch_180(touch_180);
    g_flip_state.last_rc = send_dcs36(dcs_for_mode(m));
}

static inline int iabs32(int v) {
    return (v < 0) ? -v : v;
}

/* Minimalist geometric flip glyph in local (dx, dy) in [0..116] x [0..116],
 * centered at (58, 41) in the upper half of the circle (matching button 4's
 * power icon above "1m"). Returns 15 (opaque fg) or 0 (transparent). */
static uint32_t flip_icon_alpha(int dx, int dy, uint32_t mode) {
    if (mode == 2u) {
        /* 180 deg: horizontal axis + top solid triangle + bottom outline triangle */
        if (dy >= 40 && dy <= 42 && dx >= 38 && dx <= 78) {
            return 15u;
        }
        int adx = iabs32(dx - 58);
        if (dy >= 24 && dy <= 36) {
            if (adx * 12 <= (dy - 24) * 15) {
                return 15u;
            }
        }
        if (dy >= 46 && dy <= 58) {
            int rem = (58 - dy) * 15 - adx * 12;
            if (rem >= 0 && (dy <= 48 || rem <= 42)) {
                return 15u;
            }
        }
        return 0u;
    }

    /* Off (0), Mirror (1), 180+Mirror (3): vertical axis + mirrored triangles */
    if (dx >= 57 && dx <= 59 && dy >= 25 && dy <= 57) {
        return 15u;
    }
    if (mode == 3u && dy >= 40 && dy <= 42 && dx >= 52 && dx <= 64) {
        return 15u;
    }
    int ady = iabs32(dy - 41);
    /* Left solid triangle: tip (36, 41), base x=52, y in [28..54] */
    if (dx >= 36 && dx <= 52) {
        if (ady * 16 <= (dx - 36) * 13) {
            return 15u;
        }
    }
    /* Right triangle: tip (80, 41), base x=64, y in [28..54] */
    if (dx >= 64 && dx <= 80) {
        int rem = (80 - dx) * 13 - ady * 16;
        if (rem >= 0) {
            if (mode == 3u || dx <= 66 || rem <= 52) {
                return 15u;
            }
        }
    }
    return 0u;
}

/* Called by Hook 1 (0x4d33671f0) to draw our 5th button in Monitor Settings */
void bf_draw_flip_button(void *ctx, const uint16_t *pos_xy) {
    fn_ui_draw_rect_t draw_rect = (fn_ui_draw_rect_t)(uintptr_t)FN_UI_DRAW_RECT;
    fn_ui_draw_text_t draw_text = (fn_ui_draw_text_t)(uintptr_t)FN_UI_DRAW_TEXT;

    uint32_t m = g_flip_state.flip_mode & 3u;
    uint16_t x = pos_xy[0];
    uint16_t y = pos_xy[1];

    /* 1. Clear 117x117 button cell to transparent RGBA4444 (0x0000) */
    ui_rect_t cell;
    cell.x = x;
    cell.y = y;
    cell.w = 0x75u;
    cell.h = 0x75u;
    draw_rect(ctx, &cell, 0u);

    /* 2. Render crisp native font24 label FIRST onto transparent cell so
     *    draw_text's bg=0x0000 never punches a box into our circle. */
    const char *short_lbl;
    switch (m) {
    case 1u:  short_lbl = "MIR";  break;
    case 2u:  short_lbl = "180";  break;
    case 3u:  short_lbl = "180M"; break;
    default:  short_lbl = "FLIP"; break;
    }

    ui_textbox_t tb;
    tb.x = x;
    tb.y = (uint16_t)(y + 66u);
    tb.w = 0x75u;
    tb.h = 30u;
    tb.text = short_lbl;
    tb.reserved0 = 0;
    tb.color_id = 1u;  /* 0xFFFF white -> clean 4-bit alpha in low nibble */
    tb.font_id = 1u;   /* font24 (supports A-Z, 0-9) */
    tb.align = 5u;     /* H-center (1) | V-center (4) */
    tb.kerning = 0u;
    tb.pad = 0u;
    draw_text(ctx, &tb);

    /* 3. Composite circular button (matching BF Monitor Settings style:
     *    black + subtle ring when Off, solid white when Active) + flip icon
     *    + alpha-blended native font24 label directly in ctx->fb (RGBA4444). */
    uint8_t *ctx_b = (uint8_t *)ctx;
    uint16_t *fb = *(uint16_t * const *)(ctx_b + 8);
    uint32_t stride_bytes = *(const uint16_t *)(ctx_b + 16);
    if (!fb || stride_bytes < 2u) {
        return;
    }
    uint32_t stride_px = stride_bytes >> 1;

    uint32_t fg_l = (m != 0u) ? 5u : 15u; /* dark gray on white, white on black */

    for (int dy = 0; dy < 117; ++dy) {
        uint16_t *row = fb + (uint32_t)(y + dy) * stride_px + x;
        int ry = (dy << 1) - 116;
        int ry2 = ry * ry;
        for (int dx = 0; dx < 117; ++dx) {
            int rx = (dx << 1) - 116;
            int r2 = rx * rx + ry2;
            if (r2 >= 13924) { /* r >= 59.0px -> outside circle */
                row[dx] = 0x0000u;
                continue;
            }
            uint32_t edge_a = 15u;
            if (r2 > 12996) { /* anti-aliased rim r in (57.0, 59.0) */
                edge_a = 15u - (uint32_t)(((r2 - 12996) * 15) / 928);
            }
            uint32_t bg_l;
            if (m != 0u) {
                bg_l = 15u; /* pure white active circle */
            } else {
                bg_l = (r2 >= 12100) ? 8u : 0u; /* black fill + 2px gray ring */
            }
            uint32_t glyph_a = (uint32_t)(row[dx] & 0x000Fu);
            uint32_t icon_a = flip_icon_alpha(dx, dy, m);
            uint32_t fg_a = (icon_a > glyph_a) ? icon_a : glyph_a;
            uint32_t lum = (fg_l * fg_a + bg_l * (15u - fg_a) + 7u) / 15u;
            row[dx] = (uint16_t)((lum << 12) | (lum << 8) | (lum << 4) | edge_a);
        }
    }
}

/* Called by Hook 2 (0x4d33466fc) when Monitor Settings label state == 3.
 * font54 (54px) supports uppercase A-Z, 0-9, +-./:_ and U+00B0 (degree). */
const char *bf_get_flip_label(void) {
    switch (g_flip_state.flip_mode & 3u) {
    case 1u:  return "SCREEN FLIP: MIRROR";
    case 2u:  return "SCREEN FLIP: 180\xC2\xB0";
    case 3u:  return "SCREEN FLIP: 180\xC2\xB0 + MIRROR";
    default:  return "SCREEN FLIP: OFF";
    }
}

/* Called by Hook 3 (0x4d3346a10) when user taps button 0x1c in Monitor Settings */
void bf_on_flip_tap(void) {
    fn_ui_redraw_t redraw = (fn_ui_redraw_t)(uintptr_t)FN_UI_REDRAW;
    fn_haptic_t haptic = (fn_haptic_t)(uintptr_t)FN_HAPTIC_CLICK;

    uint32_t next = (g_flip_state.flip_mode + 1u) & 3u;
    g_flip_state.flip_mode = next;
    g_flip_state.tap_count += 1u;

    haptic(2u);
    apply_mode(next);

    /* Show "Screen Flip ..." label in Monitor Settings for 60 frames (stock cadence) */
    *(volatile uint32_t *)(uintptr_t)MONSET_LABEL_STATE = 3u;
    *(volatile uint32_t *)(uintptr_t)MONSET_TIMER_ADDR = 0x3Cu;

    /* Copy stock redraw descriptor onto stack and trigger redraw */
    const uint64_t *src = (const uint64_t *)(uintptr_t)MONSET_REDRAW_DESC;
    uint64_t desc[3];
    desc[0] = src[0];
    desc[1] = src[1];
    desc[2] = src[2];
    redraw(desc, 0u, 0u);
}

/* Called by Hook 4 (0x4d32225b8) right after LCD wake DISPON succeeds */
void bf_on_lcd_wake(void) {
    uint32_t m = g_flip_state.flip_mode & 3u;
    if (m != 0u) {
        g_flip_state.wake_count += 1u;
        g_flip_state.last_rc = send_dcs36(dcs_for_mode(m));
    }
}

static int is_shooting_live_view(void) {
    if (*(volatile uint32_t *)(uintptr_t)CAM_MODE_GLOBAL != 0u) {
        return 0;
    }
    uint32_t depth = *(volatile uint32_t *)(uintptr_t)UI_STACK_DEPTH;
    if (depth == 0u || depth >= 12u) {
        return 0;
    }
    uint64_t top_fn = *(volatile uint64_t *)(uintptr_t)(UI_STACK_ENTRIES + ((uint64_t)depth << 5));
    return (top_fn == SCREEN_LV_STILL ||
            top_fn == SCREEN_LV_MOVIE ||
            top_fn == SCREEN_LV_BASE);
}

typedef struct {
    uint32_t inited;       /* non-zero -> kept in .data (PROGBITS) in flat bin */
    uint32_t active_sess;  /* 1 while any fingers are touching */
    uint32_t valid_lv;     /* 1 if touch session started cleanly in Live View */
    uint32_t frames;       /* poll frames (~16 ms) elapsed since first touch */
    uint32_t frames_to_3;  /* frame index when active first hit 3 (0 if never) */
    uint32_t peak_fingers; /* max simultaneous active fingers in this session */
    uint32_t moved;        /* 1 if any finger drifted > 80 px Manhattan */
    uint8_t  seen_xy[4];
    uint16_t init_x[4];
    uint16_t init_y[4];
} touch_tap_ctx_t;

static touch_tap_ctx_t g_tap = { .inited = 1u };

/* Called by Hook 5 (0x4d3245f94) after FT8719 4-finger read succeeds.
 * Requires an intentional 3-finger tap (3 down quickly, minimal drag, all 3 up
 * within ~380 ms, peak == 3) in regular shooting mode (Still or Movie Live View)
 * to toggle between Normal (mode 0) and 180° + Mirror (mode 3). */
void bf_on_touch_sample(uint8_t *buf) {
    uint32_t *evs = (uint32_t *)(buf + 8);
    const uint16_t *pts = (const uint16_t *)(buf + 0x18);
    uint32_t active = 0u;
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (evs[i] == 0u || evs[i] == 2u) { /* 0=Down, 2=Contact */
            active += 1u;
        }
    }

    if (g_tap.active_sess == 0u) {
        if (active == 0u) {
            if (g_flip_state.touch_cooldown != 0u) {
                g_flip_state.touch_cooldown -= 1u;
            }
            return;
        }
        /* Fresh touch session begins */
        g_tap.active_sess = 1u;
        g_tap.frames = 0u;
        g_tap.frames_to_3 = 0u;
        g_tap.peak_fingers = 0u;
        g_tap.moved = 0u;
        g_tap.seen_xy[0] = 0u;
        g_tap.seen_xy[1] = 0u;
        g_tap.seen_xy[2] = 0u;
        g_tap.seen_xy[3] = 0u;
        g_tap.valid_lv = (g_flip_state.touch_cooldown == 0u &&
                          g_flip_state.gesture_enable != 0u &&
                          is_shooting_live_view()) ? 1u : 0u;
    }

    if (active > 0u) {
        g_tap.frames += 1u;
        if (g_tap.valid_lv != 0u) {
            if (active > g_tap.peak_fingers) {
                g_tap.peak_fingers = active;
            }
            if (active == 3u && g_tap.frames_to_3 == 0u) {
                g_tap.frames_to_3 = g_tap.frames;
            }
            for (uint32_t i = 0u; i < 4u; ++i) {
                if (evs[i] == 0u || evs[i] == 2u) {
                    uint16_t px = pts[i * 2u];
                    uint16_t py = pts[i * 2u + 1u];
                    if (g_tap.seen_xy[i] == 0u) {
                        g_tap.init_x[i] = px;
                        g_tap.init_y[i] = py;
                        g_tap.seen_xy[i] = 1u;
                    } else {
                        int d = iabs32((int)px - (int)g_tap.init_x[i]) +
                                iabs32((int)py - (int)g_tap.init_y[i]);
                        if (d > 80) {
                            g_tap.moved = 1u;
                        }
                    }
                }
            }
            /* Once 3 fingers are reached, suppress AF-point tap until full lift */
            if (g_tap.peak_fingers >= 3u) {
                *(volatile uint8_t *)(uintptr_t)TOUCH_SESSION_MAX_FINGERS = 3u;
                buf[0] = 0u;
                evs[0] = 3u;
                evs[1] = 3u;
                evs[2] = 3u;
                evs[3] = 3u;
            }
        }
        return;
    }

    /* active == 0u: all fingers lifted — evaluate intentional 3-finger tap */
    int should_fire = (g_tap.valid_lv != 0u &&
                       g_tap.peak_fingers == 3u &&
                       g_tap.frames_to_3 >= 1u &&
                       g_tap.frames_to_3 <= 12u && /* 3 fingers down within ~190 ms */
                       g_tap.frames <= 24u &&      /* all 3 up within ~380 ms */
                       g_tap.moved == 0u &&        /* <= 80 px drift per finger */
                       g_flip_state.gesture_enable != 0u &&
                       is_shooting_live_view());

    uint32_t had_3 = (g_tap.valid_lv != 0u && g_tap.peak_fingers >= 3u) ? 1u : 0u;
    g_tap.active_sess = 0u;
    g_flip_state.touch_latched = 0u;

    if (had_3) {
        *(volatile uint8_t *)(uintptr_t)TOUCH_SESSION_MAX_FINGERS = 3u;
    }

    if (should_fire) {
        uint32_t next = (g_flip_state.flip_mode == 0u) ? 3u : 0u;
        g_flip_state.flip_mode = next;
        g_flip_state.gesture_count += 1u;
        g_flip_state.touch_cooldown = 20u; /* ~320 ms debounce after toggle */

        ((fn_haptic_t)(uintptr_t)FN_HAPTIC_CLICK)(2u);
        apply_mode(next);
    }
}
