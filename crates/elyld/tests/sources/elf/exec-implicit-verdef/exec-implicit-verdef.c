//#Config:default
//#Arch:x86_64
//#Mode:dynamic
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#CompArgs:-fPIE
//#CompSoArgs:-fPIC
//#LinkArgs:-pie
//#LinkSoArgs:-soname libcompat.so --version-script=./libcompat.map
//#Shared:libcompat.c
//#ExpectDynamic:DT_VERDEF
//#ExpectDynamic:DT_VERDEFNUM
//#ExpectDynSym:compat_hook
//#DiffIgnore:.dynamic.DT_NEEDED
//#DiffIgnore:.dynamic.DT_RELA*

extern int lib_entry(void);

int compat_hook(void) { return 7; }
__asm__(".symver compat_hook,compat_hook@COMPAT_1.0");

void _start(void) { (void)(lib_entry() + compat_hook()); }
