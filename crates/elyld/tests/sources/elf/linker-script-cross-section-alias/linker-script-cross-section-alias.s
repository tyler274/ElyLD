//#Config:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-static -T ./linker-script-cross-section-alias.ld
//#ExpectSym:arch_ftrace_ops_list_func address=0xffffffff81000000
//#ExpectSym:ftrace_ops_list_func address=0xffffffff81000000
//#ExpectSym:ftrace_ops_list_func_plus8 address=0xffffffff81000008
//#ExpectSym:data_var address=0xffffffff81200000

.section .text,"ax",@progbits
.globl _start
.globl arch_ftrace_ops_list_func
arch_ftrace_ops_list_func:
  movq $ftrace_ops_list_func, %rax
  movq $ftrace_ops_list_func_plus8, %rcx
  ret
_start:
  call arch_ftrace_ops_list_func
  ret

.section .data,"aw",@progbits
.balign 8
.globl data_var
data_var:
  .quad ftrace_ops_list_func
  .quad ftrace_ops_list_func_plus8

.section .note.GNU-stack,"",@progbits
