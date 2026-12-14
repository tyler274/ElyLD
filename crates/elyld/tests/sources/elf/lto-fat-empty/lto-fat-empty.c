// Checks that an empty translation unit compiled with `-flto -ffat-lto-objects`
// links cleanly when the driver omits `--plugin` (e.g. `gcc -fno-lto`), matching
// GNU ld's `__gnu_lto_slim` detection.

//#Config:gcc
//#Compiler:gcc
//#LinkerDriver:gcc
//#Object:empty-tu.c
//#CompArgs:-O2 -flto -fuse-linker-plugin -ffat-lto-objects -fno-pie
//#LinkArgs:-fno-lto -no-pie
//#ReferenceLinkers:bfd
//#DiffIgnore:.dynamic.DT_RELA

int main(void) { return 42; }
