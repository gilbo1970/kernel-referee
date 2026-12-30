// harness test LIB            -> randomized tests on guard pages
// harness bench LIB...        -> interleaved timing, JSON
#define _GNU_SOURCE
#include "../../harness.h"
typedef size_t (*fn)(const uint8_t *, size_t, uint8_t);
static size_t libc_memchr(const uint8_t *b, size_t n, uint8_t c) {
  const uint8_t *p = memchr(b, c, n); return p ? (size_t)(p - b) : n; }

static int test(fn f) {
  size_t P = 4096, L = 64 * P;
  uint8_t *m = mmap(0, L + 2 * P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mprotect(m + P, L, PROT_READ | PROT_WRITE);
  uint8_t *lo = m + P, *hi = lo + L;
  seal();
  for (long t = 0; t < (quick ? 15000 : 400000); t++) {
    size_t n = t % 8 == 0 ? rnd() % 20000 : rnd() % 700, skew = rnd() % 64;
    uint8_t *b = t & 1 ? hi - n : lo + skew, c = rnd();
    int near = rnd() % 3;   // fill with values that differ from c by one bit or by one
    for (size_t i = 0; i < n; i++) { uint8_t v = rnd();
      if (near == 0) v = c ^ (1u << (v & 7)); else if (near == 1) v = c + 1;
      b[i] = v == c ? v + 1 : v; }
    if (n && rnd() % 8) for (int k = rnd() % 3; k >= 0; k--) b[rnd() % n] = c;
    // bytes just outside the buffer equal c, so an overread gives a wrong answer
    if (b > lo) b[-1] = c; if (b + n < hi) b[n] = c;
    size_t want = n; for (size_t i = 0; i < n; i++) if (b[i] == c) { want = i; break; }
    size_t got = f(b, n, c);
    if (got != want) { printf("n=%zu c=%u want %zu got %zu\n", n, c, want, got); return 1; }
  }
  return 0;
}

static uint8_t *big; enum { SEGS = 2 * (61 + 3) };
static uint32_t all[SEGS][1024];
static const char *W[] = {"0-32 B", "256 B", "4 KB", "64 KB"};
static double run(fn f, int w) {
  const uint32_t *lens = all[seg]; size_t dep = 0; uint64_t t0, t1;
  for (int i = 0; i < 1024; i++) sink = lens[i];
  if (w == 0) { t0 = tick(); for (int i = 0; i < 1024; i++) dep = f(big + (dep & 64) + lens[1023 - i], lens[i], 1);
    t1 = tick(); sink = dep; return (t1 - t0) / 1024.0; }
  size_t n = w == 1 ? 256 : w == 2 ? 4096 : 65536; int k = w == 1 ? 512 : w == 2 ? 64 : 6;
  t0 = tick(); for (int i = 0; i < k; i++) dep = f(big + (dep & 1) + i * 13 % 64, n, 1);   // mixed alignment
  t1 = tick(); sink = dep; return (double)(t1 - t0) / k;
}
int main(int c, char **v) {
  quick = !strcmp(v[1], "triage"); sealed = !strcmp(v[1], "sealed-bench");
  if (quick || !strcmp(v[1], "test")) return test((fn)load(v[2], "find_byte"));
  big = aligned_alloc(4096, 1 << 17); memset(big, 0, 1 << 17);   // no match: full scan
  for (int i = 0; i < SEGS * 1024; i++) all[0][i] = rnd() % 33;
  int k = c - 2;  /* c slots: room for k plus one */ void **f = need(c * sizeof *f); const char **names = need(c * sizeof *names);
  for (int i = 0; i < k; i++) f[i] = load(v[i + 2], "find_byte"), names[i] = v[i + 2];
  f[k] = libc_memchr; names[k++] = "glibc memchr";
  BENCH(fn, k, f, names, W, 4, 61);
}
