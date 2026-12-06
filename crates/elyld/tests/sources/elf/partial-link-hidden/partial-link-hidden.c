// glibc's `ld -r` of `dl-allobjs.os` then links `librtld.os` against more objects. `ld -r` must
// keep hidden globals global (so `hidden_counter` from the partial object satisfies the
// reference here) and must leave linker symbols like `_end` undefined for the final link.

//#SkipArch: ppc64le
//#ReferenceLinkers:bfd,lld,mold
//#Object:runtime.c
//#Relocatable:partial-link-hidden-1.c,partial-link-hidden-2.c
//#ExpectSym:hidden_counter
//#CompArgs:-fPIE
//#LinkArgs:-no-pie

#include "../common/runtime.h"

extern int hidden_counter __attribute__((visibility("hidden")));
int bump(void);
unsigned long end_distance(void);

void _start(void) {
  runtime_init();

  if (bump() != 1 || hidden_counter != 1) {
    exit_syscall(1);
  }
  if (end_distance() == 0) {
    exit_syscall(2);
  }
  exit_syscall(42);
}
