/* Low-memory boot stub, Firecracker PVH ELF note, vectors, and vDSO page. */

.section .text.boot._start,"ax",@progbits
.globl _start
.type _start,@function
_start:
    /* Minimal entry stub that references the higher-half kernel_main address. */
    movabs $kernel_main, %rax
    jmp *%rax
.size _start,.-_start

.section .text.boot,"ax",@progbits
.globl boot_trampoline
.type boot_trampoline,@function
boot_trampoline:
    ret
.size boot_trampoline,.-boot_trampoline

/* Firecracker / Xen PVH ELF note: XEN_ELFNOTE_PHYS32_ENTRY (type = 18). */
.section .note.Xen,"a",@note
.balign 4
.long 4                   /* namesz: "Xen\0" */
.long 4                   /* descsz: 32-bit physical entry address */
.long 18                  /* XEN_ELFNOTE_PHYS32_ENTRY */
.asciz "Xen"
.balign 4
.long _start
.balign 4

.section .vectors,"ax",@progbits
.globl exception_vectors
.type exception_vectors,@function
exception_vectors:
    iretq
.size exception_vectors,.-exception_vectors

.section .vdso,"a",@progbits
.globl vdso_blob
vdso_blob:
    .quad 0x5644534f4d4f5353
