// WRONG ON PURPOSE: an overflow is only remembered until the next finished value
// No early exit: the counter goes to 10 after an overflow and stays there. Only then does a careful pass look for the place.
#include <stddef.h>
#include <stdint.h>
static uint64_t careful(const uint8_t *b, size_t n) {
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
uint64_t varint_frame(const uint8_t *b, size_t n) {
  unsigned seen = 0;
  for (size_t i = 0; i < n; i++) {
    unsigned next = b[i] < 0x80 ? 0 : seen + 1;
    seen = (seen == 9 && b[i] > 1) ? 10 : next;
  }
  return seen ? careful(b, n) : n;
}
