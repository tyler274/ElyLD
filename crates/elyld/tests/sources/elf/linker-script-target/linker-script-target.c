//#AbstractConfig:default
//#RunEnabled:false
//#ReferenceLinkers:lld
//#Arch: x86_64
//#DiffEnabled:false

//#Config:target:default
//#LinkerScript:linker-script-target.ld
//#CompArgs:-fno-pie
//#LinkArgs:-no-pie

//#Config:unsupported:default
//#ReferenceLinkers:
//#LinkerScript:linker-script-target-unsupported.ld
//#ExpectError:elf32-sparc is not yet supported
//#CompArgs:-fno-pie
//#LinkArgs:-no-pie

//#Config:mismatch:default
//#ReferenceLinkers:
//#LinkerScript:linker-script-target-mismatch.ld
//#ExpectError:Setting the input format using TARGET is currently unsupported
//#CompArgs:-fno-pie
//#LinkArgs:-no-pie

void _start() {}
