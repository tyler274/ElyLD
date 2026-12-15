SECTIONS {
  .data 0 : {
    *(.data)
    *(.data.nobits)
  }
  .bss 0 : {
    *(.bss)
    *(.bss.progbits)
  }
}
