//#AbstractConfig:default
//#Arch:x86_64
//#Mode:dynamic
//#RunEnabled:false
//#CompArgs:-fPIC
//#CompSoArgs:-fPIC
//#LinkArgs:-shared
//#Shared:ldso.c

// Linking libc.so.6 itself with -z mark-plt against ld-linux-x86-64.so.2
// (which defines GLIBC_2.2.5) must succeed.
//#Config:self-libc:default
//#RequiresLinkerFlags:-z mark-plt
//#ReferenceLinkers:bfd
//#LinkSoArgs:-soname ld-linux-x86-64.so.2 --version-script=./ldso.map
//#PostLinkArgs:-soname libc.so.6 -z mark-plt
//#ExpectDynamic:DT_X86_64_PLT
//#ExpectDynamic:DT_X86_64_PLTSZ
//#ExpectDynamic:DT_X86_64_PLTENT
//#DiffIgnore:.dynamic.DT_X86_64_PLT
//#DiffIgnore:.dynamic.DT_X86_64_PLTSZ
//#DiffIgnore:.dynamic.DT_NEEDED
//#DiffIgnore:.dynamic.DT_RELA*

// Linking another DSO with -z mark-plt against an older libc.so.6 that only
// defines GLIBC_2.2.5 (no GLIBC_2.36 / GLIBC_ABI_DT_X86_64_PLT) must fail.
//#Config:old-libc-error:default
//#ReferenceLinkers:
//#LinkSoArgs:-soname libc.so.6 --version-script=./ldso.map
//#PostLinkArgs:-soname libconsumer.so -z mark-plt
//#ExpectErrorWild:GLIBC_ABI_DT_X86_64_PLT

extern int rtld_helper(void);

int libc_entry(void) { return rtld_helper() + 1; }
