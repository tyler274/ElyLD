/*
 * Bare-metal x86_64 higher-half kernel linker script matching moss-kernel
 * and Firecracker PVH ELF requirements:
 *  - Identity-mapped physical boot stub (.text.boot) at 1 MiB
 *  - Firecracker / Xen PVH ELF note (.note.Xen) in both PT_LOAD and PT_NOTE
 *  - Higher-half VMA (0xffffffff80000000 + offset) with physical LMA via AT(...)
 *  - Explicit PHDRS with separate RX / R / RW load segments
 *  - Custom kernel sections (.driver_inits, .exception_fixups, .percpu, .vectors, .vdso)
 *  - Page-aligned BSS + static init-page and boot-stack reservations
 */

OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

PAGE_SIZE = 4K;
PAGE_MASK = PAGE_SIZE - 1;
KERNEL_PHYS_BASE = 0x100000;
KERNEL_VIRT_BASE = 0xffffffff80000000;

PHDRS
{
    boot   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    note   PT_NOTE FLAGS(4); /* PF_R */
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    /DISCARD/ : {
        *(.interp .dynamic)
        *(.dynsym .dynstr .hash .gnu.hash)
        *(.eh_frame* .note.GNU-stack)
        *(.comment*)
    }

    . = KERNEL_PHYS_BASE;
    ASSERT((. & PAGE_MASK) == 0, "Boot PA not page aligned")
    __phys_boot_start = .;

    .text.boot : AT(KERNEL_PHYS_BASE) {
        KEEP(*(.text.boot._start))
        *(.text.boot)
    } :boot

    . = ALIGN(4);
    .note.Xen : AT(ADDR(.note.Xen)) {
        KEEP(*(.note.Xen))
    } :boot :note

    . = ALIGN(PAGE_SIZE);
    __phys_boot_end = .;

    /* Switch to higher-half kernel VMA while keeping contiguous physical LMAs. */
    . = KERNEL_VIRT_BASE + __phys_boot_end;
    ASSERT((. & PAGE_MASK) == 0, "Kernel VA not page aligned")

    __image_start = .;
    __text_start = .;
    .text : AT(ADDR(.text) - KERNEL_VIRT_BASE) {
        *(.text .text.*)
    } :text
    __text_end = .;

    . = ALIGN(PAGE_SIZE);
    .vectors : AT(ADDR(.vectors) - KERNEL_VIRT_BASE) {
        __vectors_start = .;
        KEEP(*(.vectors))
        *(.vectors.impl)
        __vectors_end = .;
    } :text

    . = ALIGN(PAGE_SIZE);
    .rodata : AT(ADDR(.rodata) - KERNEL_VIRT_BASE) {
        *(.rodata .rodata.*)
        . = ALIGN(8);
        __driver_inits_start = .;
        KEEP(*(.driver_inits*))
        __driver_inits_end = .;
        . = ALIGN(8);
        __fixups_start = .;
        KEEP(*(.exception_fixups*))
        __fixups_end = .;
    } :rodata

    . = ALIGN(PAGE_SIZE);
    .vdso : AT(ADDR(.vdso) - KERNEL_VIRT_BASE) {
        __vdso_start = .;
        KEEP(*(.vdso))
        __vdso_end = .;
    } :rodata

    . = ALIGN(PAGE_SIZE);
    .data : AT(ADDR(.data) - KERNEL_VIRT_BASE) {
        *(.data .data.*)
    } :data

    .percpu : AT(ADDR(.percpu) - KERNEL_VIRT_BASE) ALIGN(8) {
        __percpu_start = .;
        KEEP(*(.percpu .percpu.*))
        __percpu_end = .;
    } :data

    .bss : AT(ADDR(.bss) - KERNEL_VIRT_BASE) {
        . = ALIGN(16);
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } :data

    . = ALIGN(PAGE_SIZE);
    __init_pages_start = .;
    . += PAGE_SIZE * 64;
    __init_pages_end = .;

    . += 4K;
    __boot_stack = .;
    __image_end = .;
}

ASSERT(ADDR(.text.boot) == KERNEL_PHYS_BASE, "Boot VMA mismatch");
ASSERT(LOADADDR(.text.boot) == KERNEL_PHYS_BASE, "Boot LMA mismatch");
ASSERT(LOADADDR(.text) == ADDR(.text) - KERNEL_VIRT_BASE, "Text LMA mismatch");
ASSERT(LOADADDR(.rodata) == ADDR(.rodata) - KERNEL_VIRT_BASE, "Rodata LMA mismatch");
ASSERT(LOADADDR(.data) == ADDR(.data) - KERNEL_VIRT_BASE, "Data LMA mismatch");
ASSERT(__driver_inits_end > __driver_inits_start, "Missing driver_inits");
ASSERT(__fixups_end > __fixups_start, "Missing exception_fixups");
ASSERT(__percpu_end > __percpu_start, "Missing percpu");
ASSERT((__vectors_start & PAGE_MASK) == 0, "Vectors not page aligned");
ASSERT((__vdso_start & PAGE_MASK) == 0, "vDSO not page aligned");
ASSERT(__init_pages_end - __init_pages_start == PAGE_SIZE * 64, "Init pages size mismatch");
ASSERT(__boot_stack == __image_end, "Boot stack end mismatch");
