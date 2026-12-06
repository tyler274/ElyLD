ENTRY(_start)

PHDRS {
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}

SECTIONS {
  . = 0xffffffff81000000;
  .text : AT(ADDR(.text) - 0xffffffff80000000) {
    KEEP(*(.text))
  } :text

  . = ALIGN(0x200000);
  .data : AT(ADDR(.data) - 0xffffffff80000000) {
    KEEP(*(.data))
  } :data

  .ro_small : AT(ADDR(.ro_small) - 0xffffffff80000000) {
    KEEP(*(.ro_small))
  }

  . = ALIGN(0x1000);
  .init.end : AT(ADDR(.init.end) - 0xffffffff80000000) {
    __init_end = .;
  }

  .data_nosave : AT(ADDR(.data_nosave) - 0xffffffff80000000) {
    . = ALIGN(0x1000);
    __nosave_begin = .;
    KEEP(*(.data..nosave))
    . = ALIGN(0x1000);
    __nosave_end = .;
  }
}
