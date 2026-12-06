typedef int (*Func)(int);

int lib_add(int x) { return x + 10; }

Func get_lib_add(void) { return lib_add; }

static int lib_ifunc_impl(void) { return 12; }

static int (*lib_ifunc_resolver(void))(void) { return lib_ifunc_impl; }

int lib_ifunc(void) __attribute__((ifunc("lib_ifunc_resolver")));
