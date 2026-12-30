// WRONG ON PURPOSE: after a value the shift starts at 7, so the count is one too high
// The counter as decoders keep it: a shift, 0 to 63 in steps of 7. The start is not kept but follows from it.
#include <stddef.h>
#include <stdint.h>
uint64_t varint_frame(const uint8_t *b, size_t n) {
  unsigned shift = 0;
  for (size_t i = 0; i < n; i++) {
    if (shift == 63 && b[i] > 1) return 2ull << 62 | (i - 9);
    shift = b[i] < 0x80 ? 7 : shift + 7;
  }
  return shift ? 3ull << 62 | (n - shift / 7) : n;
}
