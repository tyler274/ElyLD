//#AbstractConfig:default
//#Object:runtime.c
//#CompArgs:-g -fmerge-constants -fPIC
//#ReferenceLinkers:

//#Config:only-keep-debug:default
//#LinkArgs:--only-keep-debug -no-pie
//#RunEnabled:false
//#DiffEnabled:false
//#TestOnlyKeepDebug:true
//#ExpectSym:_start
//#ExpectSym:exit_syscall
//#ExpectSection:.symtab

//#Config:only-keep-debug-compressed:only-keep-debug
//#LinkArgs:--only-keep-debug --compress-debug-sections=zlib

//#Config:only-keep-debug-build-id:only-keep-debug
//#LinkArgs:--only-keep-debug --build-id=0x123456789abcdef0

//#Config:only-keep-debug-dynamic:default
//#Mode:dynamic
//#Shared:shared.c
//#LinkArgs:-z now -no-pie
//#WildExtraLinkArgs:--only-keep-debug
//#RunEnabled:false
//#DiffEnabled:false
//#TestOnlyKeepDebug:true
//#ExpectSym:_start
//#CompSoArgs:-fPIE

//#Config:only-keep-debug-shared:default
//#Mode:dynamic
//#LinkArgs:-shared --only-keep-debug
//#RunEnabled:false
//#DiffEnabled:false
//#TestOnlyKeepDebug:true
//#ExpectSym:_start

//#Config:only-keep-debug-got-plt-syms:only-keep-debug-dynamic
//#LinkArgs:-z now
//#WildExtraLinkArgs:--only-keep-debug --got-plt-syms
//#SoSingleLinker:lld
//#ExpectSym:shared_func$got

//#Config:only-keep-debug-prelude-got-syms:only-keep-debug
//#Arch:x86_64
//#CompArgs:-g -fPIC -DPRELUDE_GOT
//#LinkArgs:--only-keep-debug --got-plt-syms --no-relax
//#ExpectSym:__ehdr_start$got section=".got"

//#Config:only-keep-debug-static:default
//#LinkArgs:-static --only-keep-debug
//#RunEnabled:false
//#DiffEnabled:false
//#TestOnlyKeepDebug:true
//#ExpectSym:_start
//#ExpectSym:exit_syscall
//#ExpectSection:.symtab

#include "../common/runtime.h"

int global_var = 42;
const char* msg1 = "non-debug merged string";
const char* msg2 = "non-debug merged string";
__attribute__((weak)) int shared_func(int x);
#ifdef PRELUDE_GOT
extern const unsigned char __ehdr_start;
#endif
void _start(void) {
  runtime_init();
  int val = global_var;
#ifdef PRELUDE_GOT
  val += __ehdr_start;
#endif
  if (shared_func) val = shared_func(val);
  if (msg1[0] == msg2[0]) val += 1;
  exit_syscall(val);
}
