int foo(void);

__attribute__((weak)) int __wrap_foo(void) { return 99; }

int call_from_native(void) { return foo(); }
