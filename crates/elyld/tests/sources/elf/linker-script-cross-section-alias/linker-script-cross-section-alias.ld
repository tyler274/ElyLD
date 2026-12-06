ENTRY(_start)

SECTIONS {
  . = 0xffffffff81000000;
  .text : {
    *(.text .text.*)
  }

  . = 0xffffffff81200000;
  .data : {
    KEEP(*(.data .data.*))
    ftrace_ops_list_func = arch_ftrace_ops_list_func;
    ftrace_ops_list_func_plus8 = arch_ftrace_ops_list_func + 8;
  }
}
