//#Config:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#LinkArgs:-r -T ./partial-link-script.ld
//#ExpectSym:fn_a
//#ExpectSym:fn_b
//#ExpectSym:__start_alloc_tags
//#ExpectSym:__stop_alloc_tags

.section .text.fn_a,"ax",@progbits
.p2align 4
.globl fn_a
fn_a:
    call ext_sym
    ret

.section .text.fn_b,"ax",@progbits
.p2align 4
.globl fn_b
fn_b:
    call fn_a
    ret

.section .discard,"a",@progbits
    .quad fn_a

.section .export_symbol,"a",@progbits
    .asciz "fn_a"

.section "___ksymtab+foo","a",@progbits
.balign 4
    .long fn_a - .
    .long 2
    .long 3

.section "___ksymtab+bar","a",@progbits
.balign 4
    .long fn_b - .
    .long 5
    .long 6

.section "___kflagstab+foo","a",@progbits
    .byte 0x11

.section "___kflagstab+bar","a",@progbits
    .byte 0x22

.section .ctors.100,"aw",@progbits
.balign 8
    .quad fn_a

.section .ctors.050,"aw",@progbits
.balign 8
    .quad fn_b

.section .ctors,"aw",@progbits
.balign 8
    .quad fn_a

.section "alloc_tags","aw",@progbits
.balign 8
    .quad fn_a
    .quad 0x1234

.section .modinfo,"a",@progbits
    .asciz "license=GPL"

.section .gnu.linkonce.this_module,"aw",@progbits
.balign 8
    .quad fn_a
