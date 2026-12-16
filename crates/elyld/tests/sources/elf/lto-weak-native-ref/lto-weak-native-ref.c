// When an LTO input precedes a non-LTO object that also weakly defines a symbol (e.g. a COMDAT
// or weak inline template instantiated in both LTO and native archive objects), the LTO definition
// wins symbol selection and the native object's weak definition is discarded. The linker plugin
// must still see `HAS_NON_IR_REF` on the selected prevailing IR symbol (including when alternative
// selection chose a later IR definition `symbol_id != looked_up`) so the LTO output emits it.

//#AbstractConfig:default
//#ReferenceLinkers:bfd
//#RequiresLinkerPlugin:true
//#Arch: x86_64
//#LinkerDriver:gcc
//#Object:runtime.c
//#CompArgs:-flto -O2 -fPIE
//#LinkArgs:-flto -O2 -nostdlib -Wl,-z,now -pie -Wl,--no-undefined
//#DiffEnabled:false

//#Config:weak-over-native:default
//#Object:lto-weak-native-ref-first.c:-flto -O2 -fPIE
//#Object:lto-weak-native-ref-second.c:-flto -O2 -fPIE
//#Archive:lto-weak-native-ref-native.c:-fno-lto -O2 -fPIE -ffunction-sections

#include "../common/runtime.h"

extern int use_second(void);
extern int native_entry(int x);

void _start(void) {
  runtime_init();
  exit_syscall(use_second() + native_entry(2));
}
