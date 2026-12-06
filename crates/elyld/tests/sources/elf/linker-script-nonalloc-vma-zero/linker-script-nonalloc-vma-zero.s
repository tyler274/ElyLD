//#Config:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-static -T ./linker-script-nonalloc-vma-zero.ld
//#ExpectSym:_start address=0xffffffff81000000
//#ExpectSym:data_var address=0xffffffff81200000
//#ExpectSym:modinfo_sym address=0xffffffff81200008
//#ExpectSection:.modinfo address=0xffffffff81200008
//#ExpectProgramHeader:LOAD flags=RX,sections=[.text]
//#ExpectProgramHeader:LOAD flags=RW,sections=[.data,.modinfo]

.section .text,"ax",@progbits
.globl _start
_start:
  ret

.section .data,"aw",@progbits
.balign 8
.globl data_var
data_var:
  .quad 0x1122334455667788

.section .debug_info,"",@progbits
  .quad 0xdeadbeef

.section .modinfo,"a",@progbits
.balign 8
.globl modinfo_sym
modinfo_sym:
  .asciz "license=GPL"

.section .note.GNU-stack,"",@progbits
