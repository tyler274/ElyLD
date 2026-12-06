ENTRY(_start)

PHDRS {
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}

SECTIONS {
  .text 0xffffffff81000000 : {
    *(.text .text.*)
  } :text

  .data 0xffffffff81200000 : {
    KEEP(*(.data .data.*))
  } :data

  .debug_info 0 : {
    KEEP(*(.debug_info))
  }

  .modinfo : {
    KEEP(*(.modinfo))
  } :data
}
