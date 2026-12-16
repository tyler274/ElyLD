__attribute__((weak, noinline)) int shared_weak_or_strong(int x) { return x + 100; }

int keep_first(int x) { return shared_weak_or_strong(x); }
