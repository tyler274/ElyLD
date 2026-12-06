//#Config:default
//#Arch:x86_64
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#CompArgs:-fno-pic -mcmodel=kernel
//#LinkArgs:-r
//#ExpectSym:read_jump_table

extern char __start___jump_table[];
extern char __stop___jump_table[];

long read_jump_table(void) { return (long)__stop___jump_table - (long)__start___jump_table; }

__asm__(".section __jump_table, \"aw\"\n.quad 1\n.previous\n");
