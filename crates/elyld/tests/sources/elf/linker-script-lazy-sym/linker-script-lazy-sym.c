//#AbstractConfig:default

//#Config:basic:default
//#RunEnabled:false
//#LinkArgs:--no-gc-sections -T tests/sources/elf/linker-script-lazy-sym/linker-script-lazy-sym.ld -no-pie
//#ReferenceLinkers:bfd
//#ExpectSym:__global_pointer$
//#ExpectWarningWild:has a LOAD segment with RWX permissions
//#DiffIgnore:segment.LOAD.RX.alignment
//#DiffIgnore:segment.LOAD.RWX.alignment
//#CompArgs:-fno-pie

void _start(void) {}
