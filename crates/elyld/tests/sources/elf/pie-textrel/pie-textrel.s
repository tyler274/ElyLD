//#AbstractConfig:base
//#Arch:x86_64
//#Mode:dynamic
//#DiffEnabled:false

//#Config:default:base
// musl does not support DT_TEXTREL in PIE executables.
//#RequiresGlibc:true
//#ReferenceLinkers:bfd
//#LinkArgs:-pie
//#ExpectDynamic:DT_TEXTREL

//#Config:notext:base
//#RequiresGlibc:true
//#ReferenceLinkers:bfd,lld
//#LinkArgs:-pie -z notext
//#ExpectDynamic:DT_TEXTREL

//#Config:relr:default
//#LinkArgs:-z pack-relative-relocs

//#Config:warn-textrel:default
//#LinkArgs:--warn-textrel
//#ExpectWarningWild:output contains dynamic relocations in read-only sections

//#Config:z-text:base
//#ReferenceLinkers:lld
//#LinkArgs:-pie -z text
//#ExpectError:R_X86_64_64

//#Config:shared:base
//#ReferenceLinkers:bfd,lld
//#LinkArgs:-shared -z notext
//#RunEnabled:false
//#ExpectDynamic:DT_TEXTREL

//#Config:shared-z-text:base
//#ReferenceLinkers:lld
//#LinkArgs:-shared -z text
//#ExpectError:R_X86_64_64

.text
.globl _start
.type _start, @function
_start:
    movabs $value, %rax
    movl (%rax), %edi
    movl $60, %eax
    syscall

.data
.globl value
value:
    .long 42

.section .note.GNU-stack,"",@progbits
