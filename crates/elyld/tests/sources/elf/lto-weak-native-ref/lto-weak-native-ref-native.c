__attribute__((weak, noinline)) int shared_weak_or_strong(int x) { return x + 200; }

int native_entry(int x) {
  int (*volatile fn)(int) = shared_weak_or_strong;
  return fn(x);
}
