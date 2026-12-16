__attribute__((visibility("hidden"))) int exported_fn(long x) { return (int)x; }

__attribute__((visibility("hidden"))) int late_exported_fn(long x) { return (int)x + 1; }
