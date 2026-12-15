SECTIONS {
  .text : {
    *(.init.text)
    . = ALIGN(64);
    *(.text.unaligned)
  }
}
