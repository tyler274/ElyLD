SECTIONS {
    /DISCARD/ : {
        *(.discard)
        *(.export_symbol)
    }

    __ksymtab 0 : ALIGN(8) { *(SORT(___ksymtab+*)) }
    __kflagstab 0 : ALIGN(1) { *(SORT(___kflagstab+*)) }
    .ctors 0 : ALIGN(8) { *(SORT(.ctors.*)) *(.ctors) }

    .text 0 : {
        *(.text .text.[0-9a-zA-Z_]*)
    }

    .codetag.alloc_tags 0 : {
        . = ALIGN(8);
        __start_alloc_tags = .;
        KEEP(*(alloc_tags))
        __stop_alloc_tags = .;
    }
}
