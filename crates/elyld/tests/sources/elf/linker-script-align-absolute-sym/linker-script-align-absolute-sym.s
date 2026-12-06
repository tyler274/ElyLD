//#Config:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-static --no-warn-rwx-segments -T ./linker-script-align-absolute-sym.ld
//#ExpectSym:setup_sig address=0x3668
//#ExpectSym:setup_size address=0x4000,is_abs=true
//#ExpectSym:setup_sects address=0x20,is_abs=true

.section .text,"ax",@progbits
.globl _start
_start:
  .space 0x3668

.section .note.GNU-stack,"",@progbits
