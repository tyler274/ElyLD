// Weak `__wrap_foo` lives in a separate LTO TU from the caller, matching
// Nix's `--wrap=__assert_fail` (weak LTO `__wrap___assert_fail`). After LTO,
// wrap must resolve to the codegen object, not the disabled IR input.

//#AbstractConfig:default
//#RequiresLinkerPlugin:true
//#Object:runtime.c
//#Object:wrap-lto-weak-def.c:-fno-lto
//#Object:wrap-lto-weak-wrap.c
//#ReferenceLinkers:
//#CompArgs:-flto
//#LinkArgs:-flto -nostdlib -z now -Wl,-wrap,foo
//#ExpectSym:__wrap_foo section=".text"

//#Config:gcc:default
//#LinkerDriver:gcc
//#CompArgs:-fPIE
//#LinkArgs:-pie

//#Config:gcc-native-dup-wrap:default
//#LinkerDriver:gcc
//#Object:wrap-lto-weak-native-dup.c:-fno-lto -fPIE
//#CompArgs:-fPIE -DWITH_NATIVE_DUP
//#LinkArgs:-pie

//#Config:clang:default
//#SkipArch:ppc64le
//#Compiler:clang
//#LinkerDriver:clang
//#ReferenceLinkers:lld
//#CompArgs:-fPIE
//#LinkArgs:-pie

#include "../common/runtime.h"

int foo(void);
#ifdef WITH_NATIVE_DUP
int call_from_native(void);
#endif

void _start(void) {
  runtime_init();
  if (foo() != 42) {
    exit_syscall(100);
  }
#ifdef WITH_NATIVE_DUP
  if (call_from_native() != 42) {
    exit_syscall(101);
  }
#endif
  exit_syscall(42);
}
