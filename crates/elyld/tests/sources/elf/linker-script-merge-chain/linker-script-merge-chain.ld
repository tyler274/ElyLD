ENTRY(_start)
SECTIONS {
    . = 0x400000;
    .rodata : { *(.prefix) *(.pool.*) *(.later) }
    .text : { *(.text) }
    /DISCARD/ : { *(.note.* .comment .data .bss) }
}
