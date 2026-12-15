//#AbstractConfig:base
//#Arch:x86_64
//#RunEnabled:false
//#CompArgs:-fno-pie -ffreestanding -mcmodel=kernel -mno-red-zone -fno-asynchronous-unwind-tables
//#Object:boot.S
//#LinkArgs:-static -no-pie -nostdlib -z max-page-size=0x1000 -T ./kernel-higher-half.ld
//#ExpectEntry:_start
//#ExpectSection:.text.boot address=0x100000
//#ExpectSection:.note.Xen
//#ExpectSection:.text
//#ExpectSection:.rodata
//#ExpectSection:.vectors
//#ExpectSection:.vdso
//#ExpectSection:.data
//#ExpectSection:.percpu
//#ExpectSection:.bss
//#ExpectProgramHeader:LOAD flags=RX,paddr=0x100000,sections=[.text.boot,.note.Xen]
//#ExpectProgramHeader:NOTE flags=R,sections=[.note.Xen]
//#ExpectProgramHeader:LOAD flags=RX,sections=[.text,*]
//#ExpectProgramHeader:LOAD flags=R,sections=[.rodata,*]
//#ExpectProgramHeader:LOAD flags=RW,sections=[.data,.percpu,.bss]
//#ExpectSym:__phys_boot_start address=0x100000
//#ExpectSym:__image_start
//#ExpectSym:__text_start
//#ExpectSym:__text_end
//#ExpectSym:__driver_inits_start
//#ExpectSym:__driver_inits_end
//#ExpectSym:__fixups_start
//#ExpectSym:__fixups_end
//#ExpectSym:__percpu_start
//#ExpectSym:__percpu_end
//#ExpectSym:__vectors_start
//#ExpectSym:__vdso_start
//#ExpectSym:__bss_start
//#ExpectSym:__bss_end
//#ExpectSym:__init_pages_start
//#ExpectSym:__init_pages_end
//#ExpectSym:__boot_stack
//#ExpectSym:__image_end

//#Config:default:base
//#ReferenceLinkers:bfd

//#Config:incremental:base
//#DiffEnabled:false
//#TestIncremental:true
//#ElyldExtraLinkArgs:--incremental

#include <stdint.h>

extern char __driver_inits_start[];
extern char __driver_inits_end[];
extern char __fixups_start[];
extern char __fixups_end[];
extern char __percpu_start[];
extern char __percpu_end[];
extern char __bss_start[];
extern char __bss_end[];
extern char __boot_stack[];

#ifdef ELYLD_INC
#define KERNEL_MARKER 0x4d4f5353u
#else
#define KERNEL_MARKER 0x454c594cu
#endif

static uint64_t driver_init_stub(void) { return KERNEL_MARKER; }

__attribute__((used, section(".driver_inits"))) static uint64_t (*const driver_init_entry)(void) =
    driver_init_stub;

__attribute__((
    used, section(".exception_fixups"))) static const uint64_t exception_fixup_entry[2] = {0x1000,
                                                                                           0x2000};

__attribute__((used, section(".percpu"))) static uint64_t percpu_cpu_id = 0x1;

static uint64_t mutable_state = KERNEL_MARKER;
static uint64_t zeroed_table[8];

uint64_t kernel_main(void) {
  uint64_t acc = mutable_state + percpu_cpu_id + zeroed_table[0];
  acc += (uint64_t)(uintptr_t)__driver_inits_start;
  acc += (uint64_t)(uintptr_t)__driver_inits_end;
  acc += (uint64_t)(uintptr_t)__fixups_start;
  acc += (uint64_t)(uintptr_t)__fixups_end;
  acc += (uint64_t)(uintptr_t)__percpu_start;
  acc += (uint64_t)(uintptr_t)__percpu_end;
  acc += (uint64_t)(uintptr_t)__bss_start;
  acc += (uint64_t)(uintptr_t)__bss_end;
  acc += (uint64_t)(uintptr_t)__boot_stack;
  return acc + driver_init_entry() + exception_fixup_entry[0];
}
