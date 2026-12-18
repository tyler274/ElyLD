SECTIONS {
  . = 0x400000;
  .rodata : { *(.prefix) *(.mix.*) end_mix = .; *(.suffix) }
  . = ALIGN(0x1000);
  .text : { *(.text) }
  /DISCARD/ : { *(.note.* .comment .data .bss) }
}
