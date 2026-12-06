// Checks that an input `.interp` section with `sh_addralign > 1` (such as glibc's
// `__invoke_dynamic_linker__` array with 32-byte alignment) is not tail-padded to
// its alignment, keeping `PT_INTERP.p_filesz` equal to the exact NUL-terminated
// interpreter path length (matching GNU ld).

//#AbstractConfig:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#CompArgs:-fPIC -O2

//#Config:shared:default
//#LinkArgs:-shared
//#ExpectSym:foo

//#Config:relocatable:default
//#LinkArgs:-r
//#ExpectSym:foo

const char __invoke_dynamic_linker__[] __attribute__((section(".interp"), aligned(32))) =
    "/nix/store/00000000000000000000000000000000-glibc-2.44-57/lib/ld-linux-x86-64.so.2";

int foo(void) { return 42; }
