// WRONG ON PURPOSE: a 10th byte of 2 or 3 passes, although the value needs 65 bits
// One loop over the bytes. Between rounds it keeps a counter, 0 to 9, and where the open value starts.
#include <stddef.h>
#include <stdint.h>
uint64_t varint_frame(const uint8_t *b, size_t n) {
  size_t start = 0; unsigned seen = 0;
  for (size_t i = 0; i < n; i++) {
    if (seen == 9 && b[i] > 3) return 2ull << 62 | start;
    if (b[i] < 0x80) { seen = 0; start = i + 1; }
    else seen++;
  }
  return seen ? 3ull << 62 | start : n;
}
