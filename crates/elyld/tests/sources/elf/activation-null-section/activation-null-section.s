//#Arch: x86_64
//#CompArgs:-g
//#LinkArgs:-static

//#Config:strip-debug:default
//#LinkArgs:-static --strip-debug

# Object activation must not query the name of ELF section zero (SHN_UNDEF).
.section .text,"ax",@progbits
.globl _start
.type _start,@function
_start:
    mov $60, %eax
    mov $42, %edi
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
