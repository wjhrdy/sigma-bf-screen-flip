ENTRY(bf_res_header)

SECTIONS {
    . = 0x0;
    .text : {
        *(.text.header)
        *(.text.hooks)
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    .data : ALIGN(64) {
        *(.data .data.*)
        *(.bss .bss.*)
    }
    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.ARM*)
    }
}
