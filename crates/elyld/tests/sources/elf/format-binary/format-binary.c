// Checks positional `-b binary` / `--format=binary` input handling for both
// regular links and `-r` partial links (matching GNU ld / glib gresource).

//#AbstractConfig:default
//#Arch:x86_64
//#ReferenceLinkers:bfd

//#Config:exec:default
//#Object:runtime.c
//#CompArgs:-fno-pie
//#LinkArgs:-no-pie -z noexecstack -b binary tests/sources/elf/format-binary/payload.bin -b default

//#Config:relocatable:default
//#RunEnabled:false
//#CompArgs:-fno-pie
//#LinkArgs:-z noexecstack -r -b binary tests/sources/elf/format-binary/payload.bin -b default
//#ExpectSym:_binary_tests_sources_elf_format_binary_payload_bin_start
//#ExpectSym:_binary_tests_sources_elf_format_binary_payload_bin_end
//#ExpectSym:_binary_tests_sources_elf_format_binary_payload_bin_size

#include <stddef.h>

#include "../common/runtime.h"

extern const char _binary_tests_sources_elf_format_binary_payload_bin_start[];
extern const char _binary_tests_sources_elf_format_binary_payload_bin_end[];
extern const char _binary_tests_sources_elf_format_binary_payload_bin_size[];

void _start(void) {
  runtime_init();
  const char* start = _binary_tests_sources_elf_format_binary_payload_bin_start;
  const char* end = _binary_tests_sources_elf_format_binary_payload_bin_end;
  size_t size = (size_t)_binary_tests_sources_elf_format_binary_payload_bin_size;
  if (size != 6) {
    exit_syscall(1);
  }
  if ((size_t)(end - start) != 6) {
    exit_syscall(2);
  }
  if (start[0] != 'H' || start[1] != 'E' || start[2] != 'L' || start[3] != 'L' || start[4] != 'O' ||
      start[5] != '\n') {
    exit_syscall(3);
  }
  exit_syscall(42);
}
