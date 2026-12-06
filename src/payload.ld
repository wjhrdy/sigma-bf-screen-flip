ENTRY(bf_hw_flip_entry)

SECTIONS {
    . = 0x0;
    .text : {
        *(.text.entry)
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.ARM*)
    }
}
