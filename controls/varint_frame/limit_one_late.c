// WRONG ON PURPOSE: the counter may reach 10, so an 11th byte is accepted
// One loop over the bytes. Between rounds it keeps a counter, 0 to 9, and where the open value starts.
#include <stddef.h>
#include <stdint.h>
uint64_t varint_frame(const uint8_t *b, size_t n) {
  size_t start = 0; unsigned seen = 0;
  for (size_t i = 0; i < n; i++) {
    if (seen == 10 && b[i] > 1) return 2ull << 62 | start;
    if (b[i] < 0x80) { seen = 0; start = i + 1; }
    else seen++;
  }
  return seen ? 3ull << 62 | start : n;
}
