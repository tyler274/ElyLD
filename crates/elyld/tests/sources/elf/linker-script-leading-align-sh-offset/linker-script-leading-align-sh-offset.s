//#Config:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-static -z max-page-size=0x200000 -T ./linker-script-leading-align-sh-offset.ld
//#ExpectSym:__nosave_begin address=0xffffffff81201000
//#ExpectSection:.data_nosave address=0xffffffff81201000
//#ExpectLoadAlignment:0x200000 0x200000

.section .text,"ax",@progbits
.balign 0x1000
.globl _start
_start:
  ret

.section .data,"aw",@progbits
.balign 0x2000
  .quad 0x1234

.section .ro_small,"a",@progbits
  .byte 1, 2, 3

.section .data..nosave,"aw",@progbits
.balign 4
  .long 0xdeadbeef

.section .note.GNU-stack,"",@progbits
