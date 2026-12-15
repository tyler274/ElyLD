//#AbstractConfig:default
//#Arch:x86_64
//#Object:partial-link-script-align-2.s
//#LinkArgs:-r
//#ReferenceLinkers:bfd
//#RunEnabled:false
//#DiffEnabled:false

//#Config:secondary-align:default
//#LinkerScript:secondary-align.ld
//#ExpectSym:init_fn section=".text",offset-in-section=0x0
//#ExpectSym:main_fn section=".text",offset-in-section=0x40
//#ExpectSym:other_fn section=".text",offset-in-section=0x80
//#ExpectSection:.text size=0x90

//#Config:internal-align:default
//#LinkerScript:internal-align.ld
//#ExpectSym:init_fn section=".text",offset-in-section=0x0
//#ExpectSym:unaligned_fn section=".text",offset-in-section=0x40
//#ExpectSection:.text size=0x44

//#Config:nobits-in-progbits:default
//#LinkerScript:nobits-in-progbits.ld
//#ExpectSym:data_sym section=".data",offset-in-section=0x0
//#ExpectSym:data_nb_sym section=".data",offset-in-section=0x8
//#ExpectSym:bss_sym section=".bss",offset-in-section=0x0
//#ExpectSym:bss_pb_sym section=".bss",offset-in-section=0x10
//#ExpectSection:.data type=1,size=0x18
//#ExpectSection:.bss type=1,size=0x18

.section .init.text,"ax",@progbits
.p2align 0
.globl init_fn
init_fn:
  .byte 0x90, 0x90, 0x90, 0x90, 0x90

.section .text.aligned,"ax",@progbits
.p2align 6
.globl main_fn
main_fn:
  .fill 16, 1, 0x90

.section .text.unaligned,"ax",@progbits
.p2align 0
.globl unaligned_fn
unaligned_fn:
  .byte 0xc3, 0xc3, 0xc3, 0xc3

.section .data,"aw",@progbits
.p2align 3
.globl data_sym
data_sym:
  .quad 0x1234

.section .data.nobits,"aw",@nobits
.p2align 3
.globl data_nb_sym
data_nb_sym:
  .space 16

.section .bss,"aw",@nobits
.p2align 3
.globl bss_sym
bss_sym:
  .space 16

.section .bss.progbits,"aw",@progbits
.p2align 3
.globl bss_pb_sym
bss_pb_sym:
  .quad 0x5678

.section .note.GNU-stack,"",@progbits
