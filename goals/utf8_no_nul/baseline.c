// Reference for "clang -O3": ordinary careful C, with an 8-byte skip over ASCII. A zero byte is refused.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
size_t utf8_no_nul(const uint8_t *b, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint8_t c = b[i];
    if (c == 0) return i;
    if (c < 0x80) {
      uint64_t w;
      while (n - i >= 8 && (memcpy(&w, b + i, 8), !(((w - 0x0101010101010101ull) | w) & 0x8080808080808080ull))) i += 8;
      while (i < n && b[i] && b[i] < 0x80) i++;
      continue;
    }
    size_t left = n - i;
    if (c >= 0xC2 && c <= 0xDF) {
      if (left < 2 || (b[i + 1] & 0xC0) != 0x80) return i;
      i += 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
      if (left < 3) return i;
      uint8_t d = b[i + 1], lo = c == 0xE0 ? 0xA0 : 0x80, hi = c == 0xED ? 0x9F : 0xBF;
      if (d < lo || d > hi || (b[i + 2] & 0xC0) != 0x80) return i;
      i += 3;
    } else if (c >= 0xF0 && c <= 0xF4) {
      if (left < 4) return i;
      uint8_t d = b[i + 1], lo = c == 0xF0 ? 0x90 : 0x80, hi = c == 0xF4 ? 0x8F : 0xBF;
      if (d < lo || d > hi || (b[i + 2] & 0xC0) != 0x80 || (b[i + 3] & 0xC0) != 0x80) return i;
      i += 4;
    } else return i;
  }
  return n;
}
