static const char s1[] = "hello_from_dso";
static const char s2[] = "second_from_dso";

const char* const ext_ro_ptr __attribute__((aligned(32))) = s1;
const char* const ext_ro_ptr2 __attribute__((aligned(32))) = s2;
