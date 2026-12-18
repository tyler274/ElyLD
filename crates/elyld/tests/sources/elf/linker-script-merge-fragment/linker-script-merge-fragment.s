//#AbstractConfig:default
//#Arch:x86_64
//#RunEnabled:false
//#LinkArgs:-no-pie --no-gc-sections
//#LinkerScript:linker-script-merge-fragment.ld
//#ExpectSym:pool address=0x400003,section=".rodata"
//#ExpectSym:constant address=0x400010,section=".rodata"
//#ExpectSectionBytes:.rodata=0x61626364656600 0..7

//#Config:gnu:default
//#ReferenceLinkers:bfd
//#NoSection:.marker

//#Config:lld:default
//#ReferenceLinkers:lld
//#ElyldExtraLinkArgs:--keep-script-markers
//#ExpectSection:.marker size=0,flags=A,type=1
//#ExpectSym:boundary address=0x401000,section=".marker"

.section .prefix,"a"
.ascii "abc"
.section .pool.str,"aMS",@progbits,1
.globl pool
pool: .asciz "def"
.section .pool.cst,"aM",@progbits,16
.balign 16
.globl constant
constant: .quad 1, 2
.text
.globl _start
_start: ret
