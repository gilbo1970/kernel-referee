// Reference for "clang -O3": the ordinary careful loop, value by value.
#include <stddef.h>
#include <stdint.h>
uint64_t varint_frame(const uint8_t *b, size_t n) {
  size_t i = 0;
  while (i < n) {
    size_t at = i;
    for (unsigned k = 0;; k++) {
      if (i == n) return 3ull << 62 | at;
      uint8_t c = b[i++];
      if (k == 9 && c > 1) return 2ull << 62 | at;
      if (c < 0x80) break;
    }
  }
  return n;
}
