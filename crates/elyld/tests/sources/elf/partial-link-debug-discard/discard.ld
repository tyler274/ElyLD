SECTIONS {
  .text : { *(.text) }
  .debug_aranges 0 : { *(.debug_aranges) }
  .debug_ranges 0 : { *(.debug_ranges) }
  /DISCARD/ : { *(.init.text) }
}
