// Verify that --no-allow-shlib-undefined does not falsely reject an undefined symbol in shared
// library A when a sibling shared library B has an unloaded transitive DT_NEEDED dependency (which
// supplies that symbol in the global runtime symbol scope). Matches GNU ld and ld.so.
//#ReferenceLinkers:bfd
//#Object:runtime.c
//#Mode:dynamic
//#CompSoArgs:-fPIC
//#Shared:shlib-undefined-sibling-a.c
//#Shared:shlib-undefined-sibling-b.c
//#LinkArgs:--no-allow-shlib-undefined -z now
//#DiffIgnore:.dynamic.DT_RELA
//#DiffIgnore:.dynamic.DT_RELAENT
//#DiffIgnore:.dynamic.DT_NEEDED
//#DiffIgnore:.dynamic.DT_RUNPATH
//#CompArgs:-fPIE
//#LinkArgs:-no-pie

#include "../common/runtime.h"

int a_fn(void);
int b_fn(void);

void _start(void) {
  runtime_init();

  if (a_fn() != 42) {
    exit_syscall(10);
  }
  if (b_fn() != 42) {
    exit_syscall(11);
  }

  exit_syscall(42);
}
