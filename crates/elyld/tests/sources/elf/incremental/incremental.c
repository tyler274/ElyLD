//#AbstractConfig:base
//#Object:runtime.c
//#TestIncremental:true
//#DiffEnabled:false

//#AbstractConfig:direct:base
//#CompArgs:-fPIE
//#LinkArgs:-nostdlib -znow -no-pie
//#ElyldExtraLinkArgs:--incremental

//#Config:default:direct

//#Config:opt0:direct
//#CompArgs:-O0

//#Config:opt1:direct
//#CompArgs:-O1

//#Config:opt2:direct
//#CompArgs:-O2

//#Config:opt3:direct
//#CompArgs:-O3

//#Config:os:direct
//#CompArgs:-Os

//#Config:ccache:direct
//#CompilerWrapper:ccache

//#Config:lto:base
//#RequiresLinkerPlugin:true
//#LinkerDriver:gcc
//#CompArgs:-flto -O1 -fno-pie
//#LinkArgs:-flto -O1 -nostdlib -Wl,-z,now -no-pie
//#ElyldExtraLinkArgs:-Wl,--incremental
//#IncrementalAllowFallback:true
//#SkipArch:ppc64le

//#Config:clang-opt0:direct
//#Compiler:clang
//#CompArgs:-O0

//#Config:clang-opt1:direct
//#Compiler:clang
//#CompArgs:-O1

//#Config:clang-opt2:direct
//#Compiler:clang
//#CompArgs:-O2

//#Config:clang-opt3:direct
//#Compiler:clang
//#CompArgs:-O3

//#Config:clang-os:direct
//#Compiler:clang
//#CompArgs:-Os

//#Config:clang-lto:base
//#RequiresLinkerPlugin:true
//#LinkerDriver:clang
//#Compiler:clang
//#CompArgs:-flto -O1 -fno-pie
//#LinkArgs:-flto -O1 -nostdlib -Wl,-z,now -no-pie
//#ElyldExtraLinkArgs:-Wl,--incremental
//#SkipArch:ppc64le

//#Config:clang-thin:base
//#RequiresLinkerPlugin:true
//#LinkerDriver:clang
//#Compiler:clang
//#CompArgs:-flto=thin -O1 -fno-pie
// Keep ThinLTO from importing so each TU keeps cross-module relocs; that is
// what incremental skip/patch needs. `$OUT_DIR` is the test build directory.
//#LinkArgs:-flto=thin -O1 -nostdlib -Wl,-z,now -no-pie -Wl,-plugin-opt=-import-instr-limit=0 -Wl,-plugin-opt=cache-dir=$OUT_DIR/thinlto-cache
//#ElyldExtraLinkArgs:-Wl,--incremental
//#SkipArch:ppc64le

//#Config:clang-thin-O0:base
//#RequiresLinkerPlugin:true
//#LinkerDriver:clang
//#Compiler:clang
//#CompArgs:-flto=thin -O0 -fno-pie
//#LinkArgs:-flto=thin -O0 -nostdlib -Wl,-z,now -no-pie -Wl,-plugin-opt=-import-instr-limit=0 -Wl,-plugin-opt=cache-dir=$OUT_DIR/thinlto-cache
//#ElyldExtraLinkArgs:-Wl,--incremental
//#SkipArch:ppc64le

#include "../common/runtime.h"

#ifdef ELYLD_INC
#define MARKER 2
#else
#define MARKER 1
#endif

int wild_inc_marker = MARKER;

void _start(void) {
  runtime_init();
  if (wild_inc_marker != MARKER) {
    exit_syscall(101);
  }
#ifdef ELYLD_INC
  exit_syscall(43);
#else
  exit_syscall(42);
#endif
}
