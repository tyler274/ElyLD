//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:lld
//#LinkArgs:-no-pie --no-gc-sections -O2
//#ElyldExtraLinkArgs:--lld-merge-order
//#LinkerScript:linker-script-merge-interleave.ld
//#ExpectSym:first address=0x400001,section=".rodata"
//#ExpectSym:pool address=0x400004,section=".rodata"
//#ExpectSym:empty address=0x400008,section=".rodata"
//#ExpectSym:middle address=0x400009,section=".rodata"
//#ExpectSym:constant address=0x400010,section=".rodata"
//#ExpectSym:duplicate address=0x400004,section=".rodata"
//#ExpectSym:end_mix address=0x400021,section=".rodata"
//#ExpectSym:suffix address=0x400021,section=".rodata"

.section .prefix,"a"
.byte 1
.section .mix.first,"a"
.globl first
first: .byte 2
.section .mix.str,"aMS",@progbits,1
.balign 4
.globl pool
pool: .asciz "ab"
.byte 0
.globl empty
empty: .byte 0
.section .mix.middle,"a"
.globl middle
middle: .byte 3
.section .mix.cst,"aM",@progbits,16
.balign 16
.globl constant
constant: .quad 1, 2
.section .mix.duplicate,"aMS",@progbits,1
.balign 4
.globl duplicate
duplicate: .asciz "ab"
.section .mix.last,"a"
.byte 4
.section .suffix,"a"
.globl suffix
suffix: .byte 5
.text
.globl _start
_start: ret
