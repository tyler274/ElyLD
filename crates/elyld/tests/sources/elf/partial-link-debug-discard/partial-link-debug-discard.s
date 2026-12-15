// Partial links with /DISCARD/ must rewrite debug relocations targeting discarded sections to
// R_*_NONE instead of leaving dangling r_sym=0 relocations, and final links must accept both
// R_*_NONE and r_sym=0 relocations in debug sections.

//#AbstractConfig:default
//#Arch:x86_64
//#RunEnabled:false
//#DiffEnabled:false

//#Config:partial:default
//#LinkArgs:-r
//#LinkerScript:discard.ld
//#ReferenceLinkers:lld
//#ExpectSym:keep_fn
//#ExpectSectionBytes:.rela.debug_aranges=0x000000000000000000000000000000000000000000000000
//#ExpectSectionBytes:.rela.debug_ranges=0x000000000000000000000000000000000000000000000000

//#Config:final-null-sym:default
//#Object:null-sym-debug.s
//#LinkArgs:-shared -z now
//#ReferenceLinkers:lld
//#ExpectDynSym:keep_fn
//#ExpectSectionBytes:.debug_aranges=0x00000000000000000000000000000000 8..24
//#ExpectSectionBytes:.debug_ranges=0x0100000000000000 8..16

.section .init.text,"ax",@progbits
.Linit:
  ret

.section .debug_aranges,"",@progbits
.quad .Linit

.section .debug_ranges,"",@progbits
.quad .Linit

.text
.globl keep_fn
.type keep_fn, @function
keep_fn:
  ret
.size keep_fn, .-keep_fn

.section .note.GNU-stack,"",@progbits
