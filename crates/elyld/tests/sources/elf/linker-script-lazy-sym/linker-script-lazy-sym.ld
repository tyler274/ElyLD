LOAD_OFFSET = 0x10000;

SECTIONS {
    .text 0x20000 : AT(ADDR(.text) - LOAD_OFFSET) {
        *(.text .text.*)
        __global_pointer$ = . + 0x800;
    }
}

ASSERT(ADDR(.text) == 0x20000, "VMA");
ASSERT(LOADADDR(.text) == 0x10000, "LMA uses LOAD_OFFSET");
