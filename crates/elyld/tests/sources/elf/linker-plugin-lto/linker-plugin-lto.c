//#AbstractConfig:default
// TODO: Investigate why we don't emit _IO_stdin_used which is in .rodata.
//#DiffIgnore:section.rodata
//#DiffIgnore:section.got
//#RequiresLinkerPlugin:true

//#AbstractConfig:error
//#RequiresLinkerPlugin:true

//#Config:gcc:default
//#CompArgs:-flto -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkerDriver:gcc
//#LinkArgs:-flto -nostdlib -znow -no-pie

//#Config:clang:default
//#Compiler:clang
//#CompArgs:-flto -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto -nostdlib -O0 -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type

//#Config:clang-thin:default
//#Compiler:clang
//#CompArgs:-flto=thin -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto=thin -nostdlib -O0 -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type

//#Config:clang-link-gcc:error
//#Compiler:clang
//#CompArgs:-flto -fno-pie
//#LinkerDriver:gcc
//#ReferenceLinkers:
//#LinkArgs:-Wl,-znow -flto -nostdlib -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#ExpectError:(contains LLVM-IR, but the linker plugin|Wild was compiled without linker-plugin support)

//#Config:gcc-link-clang:error
//#Compiler:gcc
//#CompArgs:-flto -fno-pie
//#LinkerDriver:clang
//#ReferenceLinkers:
//#LinkArgs:-Wl,-znow -flto -nostdlib -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#ExpectError:(contains GCC-IR, but the linker plugin|Wild was compiled without linker-plugin support)
//#Cross:false

// LTO, no --plugin from the driver. Wild auto-discovers LLVMgold.so.

//#Config:clang-no-plugin:default
//#Compiler:clang
//#CompArgs:-flto -fno-pie
//#LinkerDriver:clang
//#ReferenceLinkers:
//#LinkArgs:-Wl,-znow -nostdlib -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type
//#DiffEnabled:false

// Direct wild invocation, no --plugin. Auto-discovers liblto_plugin.so.

//#Config:gcc-no-plugin:default
//#Compiler:gcc
//#CompArgs:-flto -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkArgs:-nostdlib -znow -no-pie
//#ReferenceLinkers:
//#DiffEnabled:false
//#Cross:false

//#Config:gcc-thin:default
//#Compiler:gcc
//#CompArgs:-flto=auto -fno-pie
//#LinkerDriver:gcc
//#LinkArgs:-flto=auto -nostdlib -znow -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c

// The only LTO input is in an archive and we end up not using it.

//#Config:clang-empty-lto:default
//#Compiler:clang
//#Object:runtime.c
//#Archive:empty.c:-flto
//#Object:linker-plugin-lto-2.c
//#ReferenceLinkers:
//#LinkerDriver:clang
//#LinkArgs:-flto -nostdlib -no-pie
//#DiffEnabled:false
//#CompArgs:-fno-pie

// The only LTO input is in an archive and we end up not using it.

//#Config:gcc-empty-lto:default
//#Compiler:gcc
//#Object:runtime.c
//#Archive:empty.c:-flto
//#Object:linker-plugin-lto-2.c
//#LinkerDriver:gcc
//#LinkArgs:-flto -nostdlib -znow -no-pie
//#CompArgs:-fno-pie

//#Config:gcc-driver-with-unclaimed-llvm-ir-archive:default
//#Compiler:clang
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#Archive:unclaimed.c:-flto
//#ReferenceLinkers:
//#LinkerDriver:gcc
//#LinkArgs:-flto -nostdlib -no-pie
//#CompArgs:-fno-pie

// Linker message with format string.

//#Config:clang-format-string:error
//#Compiler:clang
//#LinkerDriver:clang
//#ReferenceLinkers:
//#LinkArgs:-Wl,-znow -flto -nostdlib -Wl,-plugin-opt=jobs=foo -no-pie
//#Archive:empty.c:-flto
//#ExpectError:Error from linker plugin: Invalid parallelism level: foo
//#CompArgs:-fno-pie

//#Config:plugin-not-found:error
//#Compiler:clang
//#CompArgs:-flto -fno-pie
//#LinkArgs:--plugin=/does/not/exist -no-pie
//#ExpectError:No such file or directory

//#Config:gcc-fat-objects:default
//#Compiler:gcc
//#CompArgs:-flto -ffat-lto-objects -O1 -fPIE
//#LinkerDriver:gcc
//#LinkArgs:-Wl,-znow -flto -ffat-lto-objects -O1 -nostdlib -pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section-diff-failed..text
//#DoesNotContain: foo

//#Config:clang-fat-objects:default
//#Compiler:clang
//#CompArgs:-flto -ffat-lto-objects -O1 -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto -ffat-lto-objects -nostdlib -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section-diff-failed..text
//#DiffIgnore:section.eh_frame.type
//#DoesNotContain: foo

// Fat LTO objects linked without -flto on the link line (native ELF).

//#Config:gcc-fat-native:default
//#Compiler:gcc
//#CompArgs:-flto -ffat-lto-objects -O1 -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkArgs:-nostdlib -znow -no-pie
//#ReferenceLinkers:
//#DiffEnabled:false

// CPython `_bootstrap_python`: objects compiled `-flto -ffat-lto-objects`,
// linked with `-fno-lto` so collect2 does not pass `--plugin`.

//#Config:gcc-fat-fno-lto:default
//#Compiler:gcc
//#CompArgs:-flto -ffat-lto-objects -O1 -fno-pie
//#LinkerDriver:gcc
//#LinkArgs:-Wl,-znow -fno-lto -nostdlib -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffEnabled:false

//#Config:clang-fat-native:default
//#Compiler:clang
//#CompArgs:-flto -ffat-lto-objects -O1 -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkArgs:-nostdlib -znow -no-pie
//#ReferenceLinkers:
//#DiffEnabled:false

// Opt-level grid (GCC full LTO).

//#Config:gcc-O0:default
//#CompArgs:-flto -O0 -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkerDriver:gcc
//#LinkArgs:-flto -O0 -nostdlib -znow -no-pie

//#Config:gcc-O2:default
//#CompArgs:-flto -O2 -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkerDriver:gcc
//#LinkArgs:-flto -O2 -nostdlib -znow -no-pie

//#Config:gcc-Os:default
//#CompArgs:-flto -Os -fno-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#LinkerDriver:gcc
//#LinkArgs:-flto -Os -nostdlib -znow -no-pie

//#Config:clang-O2:default
//#Compiler:clang
//#CompArgs:-flto -O2 -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto -nostdlib -O2 -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type

//#Config:clang-Os:default
//#Compiler:clang
//#CompArgs:-flto -Os -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto -nostdlib -Os -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type

//#Config:clang-thin-O2:default
//#Compiler:clang
//#CompArgs:-flto=thin -O2 -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto=thin -nostdlib -O2 -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type

// Clang `-Wl,-mllvm,...` must reach the plugin, not `-m` emulation. GNU ld
// treats `-mllvm` as `-m llvm`; this config is Wild-only.

//#Config:clang-mllvm:default
//#Compiler:clang
//#CompArgs:-flto -fno-pie
//#LinkerDriver:clang
//#SkipLinker:ld
//#SkipLinker:lld
//#SkipLinker:mold
//#SkipLinker:gold
//#DiffEnabled:false
//#LinkArgs:-Wl,-znow -flto -nostdlib -O0 -Wl,-mllvm,-import-instr-limit=100 -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c

// Same via `--plugin-opt` (mold lto-llvm2.sh).

//#Config:clang-plugin-opt:default
//#Compiler:clang
//#CompArgs:-flto -fno-pie
//#LinkerDriver:clang
//#LinkArgs:-Wl,-znow -flto -nostdlib -O0 -Wl,-plugin-opt=jobs=1 -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#DiffIgnore:section.eh_frame.type

// GCC fat objects linked with the Clang driver / LLVM plugin. Wild does not
// fall back to the native ELF in a GCC fat object when LLVMgold leaves it
// unclaimed (mold lto-mixed-gcc-fat).

//#Config:mixed-gcc-fat-llvm:error
//#Compiler:gcc
//#CompArgs:-flto -ffat-lto-objects -O1 -fno-pie
//#LinkerDriver:clang
//#ReferenceLinkers:
//#LinkArgs:-Wl,-znow -flto -nostdlib -no-pie
//#Object:runtime.c
//#Object:linker-plugin-lto-2.c
//#ExpectError:contains GCC-IR, but the linker plugin

#include "../common/runtime.h"

int foo();

void _start(void) {
  runtime_init();
  exit_syscall(foo());
}
