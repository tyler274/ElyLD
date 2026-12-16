// Verify that `-Ttext=<high addr>`, `--section-start=.text=<high addr>`, and
// `-Ttext-segment=<high addr>` place `.rodata`, `.eh_frame`, `.data`, and `.bss`
// near `.text` so PC-relative relocations do not overflow when `.text` is >2 GiB
// above the default load address (e.g. Wine's `loader/wine-preloader`).

//#AbstractConfig:base
//#Arch:x86_64
//#Mode:static
//#CompArgs:-fPIE -O2
//#Object:../common/runtime.c

//#Config:ttext:base
//#ReferenceLinkers:bfd,lld
//#LinkArgs:-Ttext=0x7d7d00000000 -no-pie
//#ExpectSym:_start address=0x7d7d00000000

//#Config:section-start:base
//#ReferenceLinkers:bfd,lld
//#LinkArgs:--section-start=.text=0x7d7d00000000 -no-pie
//#ExpectSym:_start address=0x7d7d00000000

//#Config:ttext-segment:base
//#ReferenceLinkers:bfd
//#LinkArgs:-Ttext-segment=0x7d7d00000000 -no-pie --undefined=__executable_start
//#ExpectSym:__executable_start address=0x7d7d00000000

#include "../common/runtime.h"

const char msg[] = "wine-preloader-rodata";
__attribute__((used)) int data_var = 42;
__attribute__((used)) int bss_var;

void _start(void) {
  runtime_init();
  int ok = (msg[0] == 'w' && msg[4] == '-' && data_var == 42 && bss_var == 0);
  exit_syscall(ok ? 42 : 1);
}
