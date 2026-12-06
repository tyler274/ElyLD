extern int hidden_counter __attribute__((visibility("hidden")));
extern char _end[] __attribute__((visibility("hidden")));

int bump(void) { return ++hidden_counter; }

// Resolved only in the final link; the partial link must not bind `_end` to its own output.
unsigned long end_distance(void) { return (unsigned long)_end - (unsigned long)&hidden_counter; }
