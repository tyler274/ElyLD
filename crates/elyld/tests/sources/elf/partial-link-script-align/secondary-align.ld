SECTIONS {
  .text : {
    *(.init.text)
    *(.text.aligned)
  }
}
