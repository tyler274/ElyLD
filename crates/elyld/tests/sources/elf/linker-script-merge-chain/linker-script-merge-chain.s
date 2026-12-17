// The first wildcard's padding changes the VMA used by the next merge class.
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-no-pie --no-gc-sections
//#LinkerScript:linker-script-merge-chain.ld
//#ExpectSym:pool address=0x400003,section=".rodata"
//#ExpectSym:constant address=0x400010,section=".rodata"
//#ExpectSym:later address=0x400020,section=".rodata"
//#ExpectSym:_start address=0x400030,section=".text"
//#ExpectSection:.rodata size=48
//#ExpectSectionBytes:.rodata=0x61626364656600 0..7
//#ExpectSectionBytes:.rodata=0x01000000000000000200000000000000 16..32
//#ExpectSectionBytes:.rodata=0x03000000000000000400000000000000 32..48

.section .prefix,"a"
.ascii "abc"
.section .pool.str,"aMS",@progbits,1
.globl pool
pool: .asciz "def"
.section .pool.cst,"aM",@progbits,16
.balign 16
.globl constant
constant: .quad 1, 2
.section .later,"aM",@progbits,16
.balign 16
.globl later
later: .quad 3, 4
.text
.globl _start
_start: ret
