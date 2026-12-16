// Strong IR definition overrides `first`'s weak definition (`symbol_id != looked_up`).
__attribute__((noinline)) int shared_weak_or_strong(int x) { return x + 20; }

int use_second(void) { return shared_weak_or_strong(0); }
