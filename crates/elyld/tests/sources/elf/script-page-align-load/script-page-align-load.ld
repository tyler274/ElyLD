SECTIONS
{
  . = 0;
  .hash : { *(.hash) }
  .gnu.hash : { *(.gnu.hash) }
  . = ALIGN(4096);
  .eh_frame : { *(.eh_frame) }
  . = ALIGN(4096);
  .text :
  {
    *(.text)
    *(.text.*)
    *(.plt)
    . = ALIGN(16);
  }
  . = ALIGN(4096);
  .data :
  {
    *(.got.plt)
    *(.got)
    *(.data*)
    *(.bss*)
  }
  . = ALIGN(4096);
  .dynamic : { *(.dynamic) }
  . = ALIGN(4096);
  .rela : { *(.rela.dyn) }
  . = ALIGN(4096);
  .rodata : { *(.rodata*) }
  . = ALIGN(4096);
  .dynsym : { *(.dynsym) }
  . = ALIGN(4096);
  .dynstr : { *(.dynstr) }
}
