int compat_hook_impl(void) { return 1; }
__asm__(".symver compat_hook_impl,compat_hook@COMPAT_1.0");

int lib_entry(void) { return compat_hook_impl(); }
