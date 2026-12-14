//#AbstractConfig:default

//#Config:basic:default
//#RunEnabled:false
//#LinkArgs:-T tests/sources/elf/linker-script-phdrs-at/linker-script-phdrs-at.ld -no-pie
//#ReferenceLinkers:bfd
//#ExpectProgramHeader:LOAD paddr=0x1000
//#DiffIgnore:segment.RISCV_ATTRIBUTES.*
//#DiffIgnore:riscv_attributes.*
//#CompArgs:-fno-pie

void _start(void) {}
int data_var = 1;
