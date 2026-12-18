ENTRY(_start)
SECTIONS {
    . = 0x400000;
    .rodata : { *(.prefix) *(.pool.*) }
    . = ALIGN(4096);
    .marker : { boundary = .; }
    .text : { *(.text) }
    /DISCARD/ : { *(.note.* .comment .data .bss) }
}
