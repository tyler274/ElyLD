//#AbstractConfig:default
//#Arch:x86_64
//#RequiresGlibc:true
//#Mode:dynamic
//#Object:runtime.c
//#CompArgs:-fno-pie
//#CompSoArgs:-fPIC
//#LinkArgs:-no-pie -z lazy
//#Shared:nopie-rela-plt-bind-now-lib.c
//#DiffIgnore:.dynamic.DT_NEEDED
//#DiffIgnore:.dynamic.DT_RELA*
//#DiffIgnore:.dynamic.DT_FLAGS*

//#Config:run:default
//#ReferenceLinkers:bfd

//#Config:bind-now-dtags:default
//#ReferenceLinkers:
//#CompArgs:-fno-pie -DCHECK_BIND_NOW=1
//#ExpectSection:.rela.plt
//#ExpectDynamic:DT_JMPREL
//#ExpectDynamic:DT_FLAGS
//#ExpectDynamic:DT_FLAGS_1

#include "../common/runtime.h"

#ifdef CHECK_BIND_NOW
#include <elf.h>
extern const Elf64_Dyn _DYNAMIC[];
#endif

typedef int (*Func)(int);

extern int lib_add(int x);
extern int lib_ifunc(void);
extern Func get_lib_add(void);

void _start(void) {
  runtime_init();

  if (lib_add(20) != 30) {
    exit_syscall(1);
  }
  if (lib_ifunc() != 12) {
    exit_syscall(2);
  }
  if ((Func)lib_add != get_lib_add()) {
    exit_syscall(3);
  }

#ifdef CHECK_BIND_NOW
  int has_bind_now = 0;
  int has_flags_1_now = 0;
  for (const Elf64_Dyn* dyn = _DYNAMIC; dyn->d_tag != DT_NULL; ++dyn) {
    if (dyn->d_tag == DT_FLAGS && (dyn->d_un.d_val & DF_BIND_NOW) != 0) {
      has_bind_now = 1;
    }
    if (dyn->d_tag == DT_FLAGS_1 && (dyn->d_un.d_val & DF_1_NOW) != 0) {
      has_flags_1_now = 1;
    }
  }
  if (!has_bind_now) {
    exit_syscall(4);
  }
  if (!has_flags_1_now) {
    exit_syscall(5);
  }
#endif

  exit_syscall(42);
}
