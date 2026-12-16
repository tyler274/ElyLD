// An LTO object preceding a non-LTO static archive on the command line must satisfy symbol
// references before the archive is searched, so an archive member defining the same symbols is not
// extracted (matching GNU ld). Conversely, if the archive precedes the LTO object, the archive
// member is extracted and collides with the direct LTO object.

//#AbstractConfig:default
//#ReferenceLinkers:bfd
//#RequiresLinkerPlugin:true
//#Arch: x86_64
//#LinkerDriver:gcc
//#Object:runtime.c
//#CompArgs:-flto -O2 -fPIE
//#LinkArgs:-flto -O2 -nostdlib -Wl,-z,now -pie
//#DiffEnabled:false

//#Config:lto-before-archive:default
//#Object:lto-archive-order-def.c:-flto -O2 -fPIE
//#Archive:lto-archive-order-def-nolto.c:-fno-lto -O2 -fPIE
//#Archive:lto-archive-order-other.c:-fno-lto -O2 -fPIE

//#Config:archive-before-lto:default
//#Archive:lto-archive-order-def-nolto.c:-fno-lto -O2 -fPIE
//#Archive:lto-archive-order-other.c:-fno-lto -O2 -fPIE
//#Object:lto-archive-order-def.c:-flto -O2 -fPIE
//#ExpectError:from_def

#include "../common/runtime.h"

extern int from_def(void);
extern int from_other(void);

void _start(void) {
  runtime_init();
  exit_syscall(from_def() + from_other());
}
