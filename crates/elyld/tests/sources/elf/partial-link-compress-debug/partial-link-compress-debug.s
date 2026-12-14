// Regression test for partial link (`-r`) with `--compress-debug-sections=...`
// on objects whose debug sections were compressed by the assembler (`-g -Wa,--compress-debug-sections`),
// as produced by NixOS glibc (`separateDebugInfo = true`) for `csu/Scrt1.o` / `csu/rcrt1.o`.

//#AbstractConfig:base
//#Arch:x86_64
//#CompArgs:-g -Wa,--compress-debug-sections
//#RunEnabled:false
//#DiffEnabled:false
//#ExpectSection:.debug_line
//#ExpectSection:.rela.debug_line

//#Config:zlib:base
//#LinkArgs:-r --compress-debug-sections=zlib

//#Config:zstd:base
//#ReferenceLinkers:
//#LinkArgs:-r --compress-debug-sections=zstd

.text
.globl _start
_start:
  ret
