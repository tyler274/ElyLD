#include <stdlib.h>

#include <string>

#include "wrap-lto-assert.h"

void wrap_lto_assert_panic() {
  std::string why = "wrapped";
  (void)why;
  _Exit(42);
}
