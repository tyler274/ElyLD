// Exercises the parts of a static binary the linker is responsible for: TLS,
// constructors, IRELATIVE / function pointers, and (when built as static-PIE)
// self-relocation of data pointers.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static __thread int tls_counter = 40;
static int ctor_ran;
static const char *greeting = "hello";

__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }

static int add_two(int x) { return x + 2; }
static int (*volatile fn)(int) = add_two;

int main(void) {
    if (!ctor_ran) return 1;
    tls_counter = fn(tls_counter);
    char *buf = malloc(64);
    if (!buf) return 2;
    snprintf(buf, 64, "%s from %s: %d", greeting, ELYLD_VARIANT, tls_counter);
    if (strlen(buf) < 10) return 3;
    puts(buf);
    free(buf);
    return 0;
}
