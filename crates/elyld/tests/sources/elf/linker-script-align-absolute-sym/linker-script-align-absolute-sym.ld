ENTRY(_start)

SECTIONS {
  . = 0;
  .text : {
    KEEP(*(.text))
  }
  .signature : {
    setup_sig = .;
    LONG(0x5a5aaa55)
    setup_size = ALIGN(ABSOLUTE(.), 4096);
    setup_sects = ABSOLUTE(setup_size / 512);
    ASSERT(setup_sects >= 5, "The setup must be at least 5 sectors in size");
  }
}
