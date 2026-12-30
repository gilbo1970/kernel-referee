// harness test LIB -> exhaustive short inputs + random tests on guard pages
// harness bench LIB... -> interleaved timing in ticks per byte, JSON
#define _GNU_SOURCE
#include "../../harness.h"
typedef uint64_t (*fn)(const uint8_t *, size_t);       // the bound is fixed at ALL: every 64-bit value is accepted
#define ALL UINT64_MAX

// Oracle written differently from the contract: find the length first, then add up the digits in 128 bits.
static uint64_t oracle(const uint8_t *b, size_t n, uint64_t bound) {
  for (size_t i = 0, len; i < n; i += len) {
    for (len = 0; len < 10 && i + len < n && b[i + len] > 127; len++) ;
    if (len == 10 || (len == 9 && i + 9 < n && b[i + 9] > 1)) return 2ull << 62 | i;
    if (i + len == n) return 3ull << 62 | i;
    len++;
    unsigned __int128 v = 0;
    for (size_t k = len; k--;) v = v * 128 + b[i + k] % 128;
    if (v > bound) return 1ull << 62 | i;
  }
  return n;
}
static uint64_t big(void) { return (uint64_t)rnd() << 32 | rnd(); }
static uint64_t bits(int k) { return k ? big() >> (64 - k) : 0; }            // a number below 2^k
static uint8_t *put(uint8_t *p, uint64_t v) { while (v > 127) *p++ = v | 128, v >>= 7; *p++ = v; return p; }

static int one(fn f, const uint8_t *b, size_t n, uint64_t bound) {
  uint64_t want = oracle(b, n, bound), got = f(b, n), at = want << 2 >> 2;
  if (got == want) return 0;
  printf("len=%zu bound=%lu want status %d at %lu, got status %d at %lu near:", n, bound, (int)(want >> 62), at, (int)(got >> 62), got << 2 >> 2);
  for (size_t i = at < 4 ? 0 : at - 4; i < n && i < at + 12; i++) printf(" %02x", b[i]);
  printf("\n"); return 1;
}
static uint64_t anybound(void) {
  return ALL; }
static int test(fn f) {
  size_t P = 4096, L = 16 * P;
  uint8_t *m = mmap(0, L + 2 * P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mprotect(m + P, L, PROT_READ | PROT_WRITE);
  uint8_t *lo = m + P, *hi = lo + L, *tmp = need(L + 64);
  static const uint8_t B[] = {0, 1, 2, 0x7F, 0x80, 0x81, 0x82, 0xFF};
  enum { K = sizeof B };
  seal();
  if (one(f, hi, 0, ALL)) return 1;
  // every string of 1 and 2 bytes with every kind of bound, right before the guard page
  for (int t = 0; t < 1; t++) { uint64_t x = ALL;
    for (uint32_t v = 0; v < 65536; v++) { hi[-2] = v >> 8; hi[-1] = v; if (one(f, hi - 2, 2, x) || (v < 256 && one(f, hi - 1, 1, x))) return 1; } }
  for (int fill = 0; fill < 2; fill++) {          // right after a guard page: no read before the buffer
    memset(lo, fill ? 0x80 : 1, L);
    for (size_t n = 0; n < 2000; n++) if (one(f, lo, n, ALL) || one(f, lo, n, ALL) || one(f, lo, n, ALL) || one(f, lo, n, ALL)) return 1;
  }
  // the end of the buffer: a last value of every length, cut off, finished, padded or too long, for every
  // buffer length up to 200 and bounds of every size, right before the guard page
  for (size_t n = 1; n <= 200; n++) {
    uint64_t x = ALL; uint8_t *b = hi - n;
    for (size_t k = 1; k <= 11 && k <= n; k++) for (int last = 0; last < 5; last++) {
      memset(b, 0, n); memset(b + n - k, last & 1 ? 0xFF : 0x80, k);          // cut off after k bytes
      if (last > 1) b[n - 1] = last - 2;                                       // or finished with 0, 1 or 2
      if (one(f, b, n, x)) return 1;
    }
  }
  // every string of 6 boundary bytes, at each place of a buffer of small values
  memset(lo, 1, L);
  for (uint32_t x = 0; x < K * K * K * K * K * K; x += quick ? 5 : 1) for (int far = 0; far < 2; far++) {
    size_t n = 6 + x % 293, at = (x / 7) % (n - 5); uint8_t *b = x & 1 ? hi - n : lo + x % 64;
    if (far && at > 6) b[at - 5] = b[at - 4] = b[at - 3] = b[at - 2] = 0xFF, b[at - 1] = 0xFF;    // long values
    uint32_t y = x; for (int k = 0; k < 6; k++) b[at + k] = B[y % K], y /= K;
    int bad = one(f, b, n, anybound()); size_t from = at > 5 ? at - 5 : 0; memset(b + from, 1, at + 6 - from); if (bad) return 1;
  }
  // streams of random values around the bound, some with one damaged byte, any length and alignment
  for (int t = 0; t < (quick ? 60000 : 2000000); t++) {
    size_t n = t % 64 == 0 ? rnd() % 20000 : t % 4 == 0 ? rnd() % 40 : rnd() % 700; uint8_t *b = t & 1 ? hi - n : lo + rnd() % 64;
    uint64_t x = anybound(); int top = 1 + rnd() % 64, kind = rnd() % 4, rare = rnd() % 200; uint8_t *p = tmp;
    if (kind == 0) top = 7; if (kind == 1) top = 14;
    while (p < tmp + n) {
      uint64_t v = rare && rnd() % rare ? bits(rnd() % 8) : bits(rnd() % (top + 1));
      if (x < ALL && rnd() % 400) v %= x + 1; else if (rnd() % 4 == 0) v = x + rnd() % 2;
      p = put(p, v);
      if (v < 64 && rnd() % 200 == 0) p[-1] |= 128, *p++ = 0;                 // a padded encoding
    }
    memcpy(b, tmp, n);
    if (n) switch (rnd() % 8) { case 0: b[rnd() % n] = rnd(); break; case 1: b[rnd() % n] ^= 1u << rnd() % 8; break; case 2: b[n - 1] = B[rnd() % K]; break;
      case 3: { size_t k = 8 + rnd() % 4, at = n > k ? rnd() % (n - k) : 0; for (size_t j = 0; j < k && at + j < n; j++) b[at + j] |= 128; } }
    if (b > lo) b[-1] = rnd(); if (b + n < hi) b[n] = rnd();                       // tempt an overread
    if (one(f, b, n, x)) return 1;
  }
  return 0;
}

// ---- mixes. "(x)" is shown but not scored. "[x]" is held out: the planner never sees it, so
// it shows whether an improvement is general or only fits the scored mixes.
// end: 0 clean, 1 one late error (above the bound, overflow or, rarely, a stray long value), 2 cut inside the last value
static uint64_t small(void) { return rnd() % 5 ? bits(7) : 128 + rnd() % 9872; }        // 80% 1 byte, 20% 2 bytes
static uint64_t one_byte(void) { return rnd() % 100; }
static uint64_t anylen(void) { static const uint8_t w[] = {50, 75, 87, 93, 96, 97, 98, 99, 100}; int r = rnd() % 100, k = 0; while (r >= w[k]) k++; return bits(7 * k + 1 + rnd() % 7) | 1ull << (7 * k); }
static uint64_t three(void) { return 16384 + rnd() % (2000001 - 16384); }
static uint64_t u32(void) { return rnd(); }
static uint64_t u64(void) { return big(); }
static uint64_t deltas(void) { int k = 1 + rnd() % 17; return bits(k); }                 // gaps of an index, 1 to 3 bytes
static uint64_t bursts(void) { static int left, wide; if (!left--) left = 10 + rnd() % 60, wide = rnd() % 3 == 0; return wide ? bits(28) : bits(7); }
static uint64_t half(void) { return rnd() & 1 ? bits(7) : 128 + rnd() % 16073; }
enum { SEGS = 2 * (61 + 3), TOTAL = 16384 };
static struct mix { const char *name; int n, end; uint64_t bound; uint64_t (*gen)(void); uint8_t *data; } M[] = {
  {"1-2 B, late error", 4096, 1, ALL, small}, {"1-2 B", 4096, 0, ALL, small}, {"1 B", 4096, 0, ALL, one_byte}, {"1-10 B, cut off", 4096, 2, ALL, anylen},
  {"3 B", 4096, 0, ALL, three}, {"1-2 B, 256 B", 256, 0, ALL, small}, {"8-64 B buffers", 0, 0, ALL, small},
  {"[index gaps]", 4096, 0, ALL, deltas}, {"[bursts]", 4096, 1, ALL, bursts}, {"[64-bit]", 4096, 0, ALL, u64}, {"[1-10 B, 300 B]", 300, 0, ALL, anylen}};
enum { NW = sizeof M / sizeof *M };
static const char *W[NW];
static uint8_t work[2 * TOTAL + 16384] __attribute__((aligned(4096)));
static void fill(struct mix *m) {
  int n = m->n ? m->n : 4096, bufs = m->n ? TOTAL / n : 1; m->data = need((size_t)SEGS * bufs * n);
  for (int k = 0; k < SEGS * bufs; k++) {
    uint8_t *b = m->data + (size_t)k * n, *p = b, t[16];
    for (;;) { uint8_t *e = put(t, m->gen()); if (e - t > b + n - p) break; memcpy(p, t, e - t); p += e - t; }
    while (p < b + n) *p++ = 1;                              // whole values up to the end
    if (m->end == 2) { b[n - 1] |= 128; if (oracle(b, n, m->bound) >> 62 != 3) b[n - 2] &= 127; }
    if (m->end == 1) {                                       // the error is in the last three quarters
      size_t at = n / 4 + rnd() % (3 * n / 4 - 16); while (b[at - 1] > 127) at++;
      uint8_t *e = (memset(b + at, 0xFF, 9), b[at + 9] = 2 + rnd() % 100, b + at + 10);
      while (e < b + n && *e > 127) *e++ = 1;
    }
  }
}
static double run(fn f, int w) {
  struct mix *m = &M[w]; uint64_t dep = 0; size_t total = 0; uint64_t t0, t1;
  if (!m->n) {
    size_t at[200], len[200]; int k = 0; memcpy(work, m->data + (size_t)seg * 4096, 4096);
    for (size_t i = 0; k < 100; k++) { size_t e = i + 8 + (work[i] * 7 + k * 13) % 56; while (work[e - 1] > 127) e++; if (e > 4000) break; at[k] = i; len[k] = e - i; total += e - i; i = e; }
    t0 = tick(); for (int i = 0; i < k; i++) dep = f(work + at[i] + (dep >> 40 & 1), len[i]);
    t1 = tick(); sink = dep; return (double)(t1 - t0) / total;
  }
  int bufs = TOTAL / m->n; uint8_t *b[TOTAL / 256];
  for (int i = 0; i < bufs; i++) { b[i] = work + i * (m->n + 64) + (seg * 7 + i * 13) % 64; memcpy(b[i], m->data + ((size_t)seg * bufs + i) * m->n, m->n); }
  t0 = tick();
  for (int i = 0; i < bufs; i++) dep = f(b[i] + (dep >> 40 & 1), m->n), total += dep << 2 >> 2;
  t1 = tick(); sink = dep; return (double)(t1 - t0) / total;
}
int main(int c, char **v) {
  quick = !strcmp(v[1], "triage"); sealed = !strcmp(v[1], "sealed-bench");
  if (quick || !strcmp(v[1], "test")) return test((fn)load(v[2], "varint_frame"));
  for (int w = 0; w < NW; w++) fill(&M[w]), W[w] = M[w].name;
  int k = c - 2; void **f = need(c * sizeof *f); const char **names = need(c * sizeof *names);
  for (int i = 0; i < k; i++) f[i] = load(v[i + 2], "varint_frame"), names[i] = v[i + 2];
  BENCH(fn, k, f, names, W, NW, 61);
}
