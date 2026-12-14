SECTIONS {
    .text : {
        *(.text .text.*)
        included_sym = .;
    }
    PROVIDE(__global_pointer$ = .);
}
