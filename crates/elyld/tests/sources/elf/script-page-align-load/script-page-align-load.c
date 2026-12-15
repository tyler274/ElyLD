// Test that a replacing SECTIONS script without PHDRS splits PT_LOAD across
// page-aligned `. = ALIGN(4096)` permission transitions (matching GNU ld on
// gnu-efi's elf_x86_64_efi.lds) and accepts `-z nocombreloc` without warnings.

//#AbstractConfig:base
//#Arch:x86_64
//#Mode:dynamic
//#CompArgs:-fPIC
//#LinkerScript:script-page-align-load.ld
//#RunEnabled:false
//#DiffEnabled:false
//#ReferenceLinkers:bfd

//#Config:nocombreloc:base
//#LinkArgs:-shared -Bsymbolic -z norelro -z nocombreloc -z common-page-size=4096 -z max-page-size=4096 --fatal-warnings
//#NoDynamic:DT_RELACOUNT

//#Config:combreloc:base
//#LinkArgs:-shared -Bsymbolic -z norelro -z combreloc -z common-page-size=4096 -z max-page-size=4096 --fatal-warnings

int data_var = 42;
const int ro_var = 7;

int _start(void) { return data_var + ro_var; }
