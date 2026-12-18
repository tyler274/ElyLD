// Each wildcard starts a separate merge fragment. The one-byte prefix makes
// the first grow by 15 bytes, invalidating all later initial VMAs.
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-no-pie --no-gc-sections
//#LinkerScript:linker-script-merge-long.ld
//#ExpectSym:v1 address=0x400010,section=".rodata"
//#ExpectSym:v64 address=0x400400,section=".rodata"
//#ExpectSym:v65 address=0x400410,section=".rodata"
//#ExpectSym:v80 address=0x400500,section=".rodata"
//#ExpectSym:_start address=0x400510,section=".text"
//#ExpectSection:.rodata size=1296
//#ExpectSectionBytes:.rodata=0x50000000000000000000000000000000 1280..1296

.section .prefix,"a"
.byte 1
.irp i,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80
.section .v\i,"aM",@progbits,16
.balign 16
.globl v\i
v\i: .quad \i, 0
.endr
.text
.globl _start
_start: ret
