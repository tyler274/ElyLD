// Unextracted static archive members with STV_HIDDEN must not contaminate the visibility of
// STV_DEFAULT definitions from loaded objects (e.g. libgcc_s.so.1 linking *_s.o with trailing
// hidden libgcc.a).

//#AbstractConfig:default
//#Arch:x86_64
//#Mode:dynamic
//#RunEnabled:false
//#CompArgs:-fPIC
//#LinkArgs:-shared -z now
//#ReferenceLinkers:bfd,lld
//#DiffIgnore:section.got
//#ExpectDynSym:exported_fn
//#ExpectDynSym:other_fn

//#Config:archive-after:default
//#Archive:unextracted-archive-hidden-visibility-1.c

//#Config:archive-before:default
//#Archive:unextracted-archive-hidden-visibility-1.c
//#Object:unextracted-archive-hidden-visibility-2.c
//#ExpectDynSym:late_exported_fn

//#Config:version-script:default
//#Archive:unextracted-archive-hidden-visibility-1.c
//#LinkArgs:--version-script=./version.map

int exported_fn(long x) { return (int)__builtin_popcountl((unsigned long)x); }

int other_fn(void) { return 42; }

int (*exported_ptr)(void) = other_fn;
