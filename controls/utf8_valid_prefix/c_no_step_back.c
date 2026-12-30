// WRONG ON PURPOSE: an open 4-byte character before the last block is judged from its middle
// UTF-8: a byte is judged from itself and the three bytes before it, 32 at a time, with the
// three-table lookup (Keiser and Lemire). The first wrong block goes character by character.
#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>
#define INLINE static inline __attribute__((always_inline))
#define AT(p) _mm256_loadu_si256((const __m256i *)(p))

static __attribute__((noinline)) size_t one_by_one(const uint8_t *b, size_t n, size_t i) {
  while (i < n) {
    uint8_t c = b[i];
    size_t left = n - i;
    if (c < 0x80) { i++; continue; }
    if (c < 0xC2 || c > 0xF4 || left < 2) return i;
    uint8_t d = b[i + 1];
    if (c < 0xE0) {
      if ((d & 0xC0) != 0x80) return i;
      i += 2;
    } else if (c < 0xF0) {
      uint8_t lo = c == 0xE0 ? 0xA0 : 0x80, hi = c == 0xED ? 0x9F : 0xBF;
      if (left < 3 || d < lo || d > hi || (b[i + 2] & 0xC0) != 0x80) return i;
      i += 3;
    } else {
      uint8_t lo = c == 0xF0 ? 0x90 : 0x80, hi = c == 0xF4 ? 0x8F : 0xBF;
      if (left < 4 || d < lo || d > hi || (b[i + 2] & 0xC0) != 0x80 || (b[i + 3] & 0xC0) != 0x80) return i;
      i += 4;
    }
  }
  return n;
}

#define ROW(...) _mm256_broadcastsi128_si256(_mm_setr_epi8(__VA_ARGS__))
#define EACH(x) _mm256_set1_epi8((char)(x))

// Nonzero wherever a byte of v does not fit the three bytes before it.
INLINE __m256i judge(__m256i v, __m256i one, __m256i two, __m256i three) {
  const __m256i high1 = ROW(2, 2, 2, 2, 2, 2, 2, 2, -128, -128, -128, -128, 33, 1, 21, 73);
  const __m256i low1 = ROW(-25, -93, -125, -125, -117, -53, -53, -53, -53, -53, -53, -53, -53, -37, -53, -53);
  const __m256i high0 = ROW(1, 1, 1, 1, 1, 1, 1, 1, -26, -82, -70, -70, 1, 1, 1, 1);
  __m256i nib = EACH(15);
  __m256i bad = _mm256_and_si256(_mm256_shuffle_epi8(high1, _mm256_and_si256(_mm256_srli_epi16(one, 4), nib)),
                                 _mm256_shuffle_epi8(low1, _mm256_and_si256(one, nib)));
  bad = _mm256_and_si256(bad, _mm256_shuffle_epi8(high0, _mm256_and_si256(_mm256_srli_epi16(v, 4), nib)));
  // 0x80 where a third or fourth byte is due: that is the one place where two continuation bytes in a row are right
  __m256i due = _mm256_max_epu8(_mm256_subs_epu8(three, EACH(0x10)), two);
  due = _mm256_and_si256(_mm256_subs_epu8(due, EACH(0x60)), EACH(0x80));
  return _mm256_xor_si256(bad, due);
}
INLINE __m256i wrong(const uint8_t *p) { return judge(AT(p), AT(p - 1), AT(p - 2), AT(p - 3)); }
INLINE __m256i wrong_first(const uint8_t *p) {      // nothing before the block: zeros, which are ASCII
  __m256i v = AT(p), z = _mm256_permute2x128_si256(v, v, 0x08);
  return judge(v, _mm256_alignr_epi8(v, z, 15), _mm256_alignr_epi8(v, z, 14), _mm256_alignr_epi8(v, z, 13));
}
INLINE int any(__m256i x) { return !_mm256_testz_si256(x, x); }
INLINE int ascii(__m256i x) { return !_mm256_movemask_epi8(x); }

size_t utf8_valid_prefix(const uint8_t *b, size_t n) {
  size_t i = 0;
  if (n >= 32 && !any(wrong_first(b))) {
    i = 32;
    for (;;) {
      while (n - i >= 128 && b[i - 1] < 0xC0 && b[i - 2] < 0xE0 && b[i - 3] < 0xF0 &&
             ascii(_mm256_or_si256(_mm256_or_si256(AT(b + i), AT(b + i + 32)), _mm256_or_si256(AT(b + i + 64), AT(b + i + 96))))) i += 128;
      if (n - i >= 128) {
        if (any(_mm256_or_si256(_mm256_or_si256(wrong(b + i), wrong(b + i + 32)), _mm256_or_si256(wrong(b + i + 64), wrong(b + i + 96))))) break;
        i += 128;
        continue;
      }
      if (n - i < 32 || any(wrong(b + i))) break;
      i += 32;
    }
    if (b[i - 1] >= 0xC0) i -= 1;                  // back to the start of an open character
    else if (b[i - 2] >= 0xE0) i -= 2;

  }
  return one_by_one(b, n, i);
}
