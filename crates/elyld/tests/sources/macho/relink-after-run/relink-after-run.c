//#Object:runtime.c
//#TestRelinkAfterRun:true
//#ElyldExtraLinkArgs:--threads=3
//#DiffIgnore:section.__unwind_info
//#InMemoryFileSystem:false

#include "../common/runtime.h"

void main(void) { exit_syscall(42); }
