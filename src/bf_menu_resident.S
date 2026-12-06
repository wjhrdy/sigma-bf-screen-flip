/*
 * SIGMA BF 1.04 resident Monitor Settings "Screen Flip" menu hooks (AArch64).
 *
 * Linked at offset 0x0 and copied to a 4 KiB-aligned permanent RTOS heap page.
 * All code is 100% PC-relative (ADRP/ADR/BL) so it runs at any 4 KiB-aligned
 * address without relocation.
 *
 * Header layout at offset +0x0000 (bf_res_header_t, 64 bytes):
 *   +0x00 u32 magic          ("BFFM" = 0x4D464642)
 *   +0x04 u32 flip_mode      (0=Off, 1=Mirror, 2=180, 3=180+Mirror)
 *   +0x08 u32 tap_count
 *   +0x0c u32 wake_count
 *   +0x10 i32 last_rc
 *   +0x14 u32 hook_bar_off   (offset of hook_bar_btn from base)
 *   +0x18 u32 hook_lbl_off   (offset of hook_draw_label from base)
 *   +0x1c u32 hook_tap_off   (offset of hook_tap from base)
 *   +0x20 u32 hook_wake_off  (offset of hook_lcd_wake from base)
 *   +0x24 u32 hook_touch_off (offset of hook_touch_poll from base)
 *   +0x28 u32 gesture_enable (1 = 3-finger tap active in shooting Live View)
 *   +0x2c u32 gesture_count
 *   +0x30 u32 touch_streak
 *   +0x34 u32 touch_latched
 *   +0x38 u32 touch_cooldown
 *   +0x3c u32 reserved0
 */

    .section .text.header, "ax"
    .global bf_res_header
    .global g_flip_state
    .align 6
bf_res_header:
g_flip_state:
    .word 0x4D464642                /* +0x00 magic "BFFM" */
    .word 0                         /* +0x04 flip_mode */
    .word 0                         /* +0x08 tap_count */
    .word 0                         /* +0x0c wake_count */
    .word 0                         /* +0x10 last_rc */
    .word hook_bar_btn - bf_res_header    /* +0x14 */
    .word hook_draw_label - bf_res_header /* +0x18 */
    .word hook_tap - bf_res_header        /* +0x1c */
    .word hook_lcd_wake - bf_res_header   /* +0x20 */
    .word hook_touch_poll - bf_res_header /* +0x24 */
    .word 1                         /* +0x28 gesture_enable (default on) */
    .word 0                         /* +0x2c gesture_count */
    .word 0                         /* +0x30 touch_streak */
    .word 0                         /* +0x34 touch_latched */
    .word 0                         /* +0x38 touch_cooldown */
    .word 0                         /* +0x3c reserved0 */

    .section .text.hooks, "ax"
    .align 4

/* =========================================================================
 * Hook 1: installed at 0x4d33671f0 inside button-bar draw (0x4d3366f40)
 *
 * Original 4 words at 0x4d33671f0..0x4d33671fc:
 *   0x4d33671f0: add  x1, sp, #0x48
 *   0x4d33671f4: bl   0x4d3365ef0
 *   0x4d33671f8: ldrb w0, [sp, #0x4d]
 *   0x4d33671fc: ldr  w5, [sp, #0x48]
 *   -> falls through to 0x4d3367200
 *
 * Live registers on entry:
 *   w0  = button_id
 *   x22 = draw ctx
 *   sp+0x44 = u16 x, sp+0x46 = u16 y
 * ========================================================================= */
    .global hook_bar_btn
hook_bar_btn:
    cmp     w0, #0x1c
    b.eq    .Ldraw_flip_btn

    /* Stock path: execute original 4 instructions and jump to 0x4d3367200 */
    add     x1, sp, #0x48
    ldr     x16, =0x4d3365ef0
    blr     x16
    ldrb    w0, [sp, #0x4d]
    ldr     w5, [sp, #0x48]
    ldr     x16, =0x4d3367200
    br      x16

.Ldraw_flip_btn:
    /* Call C helper bf_draw_flip_button(ctx=x22, pos_xy_ptr=sp+0x44)
     * Preserve caller-live x19..x23 (callee-saved anyway) and sp! */
    add     x1, sp, #0x44
    mov     x0, x22
    bl      bf_draw_flip_button
    /* Advance X coordinate by 0x93 (circle width 0x75 + gap 0x1e) and jump to 0x4d3367244 */
    ldrh    w0, [sp, #0x44]
    add     w0, w0, #0x93
    strh    w0, [sp, #0x44]
    ldr     x16, =0x4d3367244
    br      x16

/* =========================================================================
 * Hook 2: installed at 0x4d33466fc inside Monitor Settings draw (0x4d33465d0)
 *
 * Original 4 words at 0x4d33466fc..0x4d3346708:
 *   0x4d33466fc: mov w0, #0xa1
 *   0x4d3346700: bl  0x4d3372210
 *   0x4d3346704: str x0, [sp, #0x58]
 *   0x4d3346708: str xzr, [sp, #0x80]
 *   -> falls through to 0x4d334670c
 *
 * Live registers on entry:
 *   w0 = *(uint32_t *)0x4d7302250 (Monitor Settings label state: 0/1/2 stock, 3=Screen Flip)
 * ========================================================================= */
    .global hook_draw_label
hook_draw_label:
    cmp     w0, #3
    b.eq    .Lflip_label

    /* Stock path: Brightness label (0xa1) */
    mov     w0, #0xa1
    ldr     x16, =0x4d3372210
    blr     x16
    str     x0, [sp, #0x58]
    str     xzr, [sp, #0x80]
    ldr     x16, =0x4d334670c
    br      x16

.Lflip_label:
    bl      bf_get_flip_label
    str     x0, [sp, #0x58]
    str     xzr, [sp, #0x80]
    ldr     x16, =0x4d334670c
    br      x16

/* =========================================================================
 * Hook 3: installed at 0x4d3346a10 inside Monitor Settings key/tap (0x4d3346880)
 *
 * Original 4 words at 0x4d3346a10..0x4d3346a1c:
 *   0x4d3346a10: cmp  w0, #0xc
 *   0x4d3346a14: b.eq 0x4d3346b6c
 *   0x4d3346a18: b.le 0x4d3346b54
 *   0x4d3346a1c: cmp  w0, #0xd
 *   -> falls through to 0x4d3346a20
 *
 * Live registers on entry:
 *   w0 = button_id returned by 0x4d3367530 (0xb, 0xc, 0xd, 0xe, or our 0x1c)
 * ========================================================================= */
    .global hook_tap
hook_tap:
    cmp     w0, #0x1c
    b.eq    .Lhandle_flip_tap

    /* Stock dispatch */
    cmp     w0, #0xc
    b.eq    .Ltap_eq_c
    b.le    .Ltap_le_c
    cmp     w0, #0xd
    ldr     x16, =0x4d3346a20
    br      x16
.Ltap_eq_c:
    ldr     x16, =0x4d3346b6c
    br      x16
.Ltap_le_c:
    ldr     x16, =0x4d3346b54
    br      x16

.Lhandle_flip_tap:
    bl      bf_on_flip_tap
    ldr     x16, =0x4d334694c
    br      x16

/* =========================================================================
 * Hook 4: installed at 0x4d32225b8 inside LCD wake DISPON (0x4d3222510)
 *
 * Original 4 words at 0x4d32225b8..0x4d32225c4:
 *   0x4d32225b8: bl   0x4d32217a0     ; sends DISPON
 *   0x4d32225bc: mov  w19, w0
 *   0x4d32225c0: cbnz w0, 0x4d32225f8
 *   0x4d32225c4: mov  w0, w19
 *   -> falls through to 0x4d32225c8
 * ========================================================================= */
    .global hook_lcd_wake
hook_lcd_wake:
    ldr     x16, =0x4d32217a0
    blr     x16
    mov     w19, w0
    cbnz    w0, .Lwake_err
    bl      bf_on_lcd_wake
    mov     w0, w19
    ldr     x16, =0x4d32225c8
    br      x16
.Lwake_err:
    ldr     x16, =0x4d32225f8
    br      x16

/* =========================================================================
 * Hook 5: installed at 0x4d3245f94 inside touch polling task
 *
 * Original 4 words at 0x4d3245f94..0x4d3245fa0:
 *   0x4d3245f94: add  x0, sp, #0x88
 *   0x4d3245f98: bl   0x4d32227c0     ; FT8719 4-finger read -> [sp+0x88]
 *   0x4d3245f9c: cbnz w0, 0x4d3245f50 ; I2C error path
 *   0x4d3245fa0: add  x0, sp, #0x70
 *   -> falls through to 0x4d3245fa4 (bl 0x4d3033bb0)
 * ========================================================================= */
    .global hook_touch_poll
hook_touch_poll:
    add     x0, sp, #0x88
    ldr     x16, =0x4d32227c0
    blr     x16
    cbnz    w0, .Ltouch_err
    add     x0, sp, #0x88
    bl      bf_on_touch_sample
    add     x0, sp, #0x70
    ldr     x16, =0x4d3245fa4
    br      x16
.Ltouch_err:
    ldr     x16, =0x4d3245f50
    br      x16
