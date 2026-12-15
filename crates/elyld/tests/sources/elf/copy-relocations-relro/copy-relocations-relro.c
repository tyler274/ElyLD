//#Object:runtime.c
//#ReferenceLinkers:bfd,lld,mold
//#Mode:dynamic
//#CompSoArgs:-fPIC
//#LinkArgs:-z now
//#Object:copy-relocations-relro-before.c:-fPIC
//#Shared:copy-relocations-relro-dso.c
//#Archive:copy-relocations-relro-table.c:-fPIC
//#DiffIgnore:.dynamic.DT_NEEDED
//#ExpectSym:before_table section=".data.rel.ro"
//#ExpectSym:ext_ro_ptr
//#ExpectSym:ext_ro_ptr2
//#ExpectSym:my_table section=".data.rel.ro"
//#DiffMatchAny:true
//#CompArgs:-fno-pie
//#LinkArgs:-no-pie

#include "../common/runtime.h"

extern const char* const before_table[4];
extern const char* const ext_ro_ptr;
extern const char* const ext_ro_ptr2;
extern const char* const my_table[4];

static int str_eq(const char* a, const char* b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    if (*a != *b) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == *b;
}

void _start(void) {
  runtime_init();

  if (!str_eq(before_table[0], "before0")) {
    exit_syscall(10);
  }
  if (!str_eq(before_table[3], "before3")) {
    exit_syscall(11);
  }
  if (!str_eq(ext_ro_ptr, "hello_from_dso")) {
    exit_syscall(12);
  }
  if (!str_eq(ext_ro_ptr2, "second_from_dso")) {
    exit_syscall(13);
  }
  if (!str_eq(my_table[0], "entry0")) {
    exit_syscall(14);
  }
  if (!str_eq(my_table[1], "entry1")) {
    exit_syscall(15);
  }
  if (!str_eq(my_table[2], "entry2")) {
    exit_syscall(16);
  }
  if (!str_eq(my_table[3], "entry3")) {
    exit_syscall(17);
  }

  exit_syscall(42);
}
