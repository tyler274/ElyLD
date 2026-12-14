EXTERN(bar)
ENTRY(_start)
SECTIONS {
    .text : { *(.text .text.*) }
    PROVIDE(__global_pointer$ = .);
}
