//#Config:default
//#Arch:x86_64
//#Mode:dynamic
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#CompArgs:-fPIC
//#LinkArgs:-shared -T ./linker-script-progbits-nobits-merge.ld
//#ExpectSection:.rodata type=1
//#ExpectSym:initialized_val section=".rodata"

int initialized_val = -1;
int zero_val = 0;
