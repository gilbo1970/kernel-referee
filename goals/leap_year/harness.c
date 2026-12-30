// harness test LIB -> every one of the 2^32 inputs; harness bench LIB... -> timing
#define _GNU_SOURCE
#include "../../harness.h"
#include <pthread.h>
typedef uint32_t (*fn)(uint32_t);
static fn F; static volatile uint64_t bad = UINT64_MAX;
// The oracle uses no division: it walks the calendar with counters.
static void *part(void *a) {
  uint64_t lo = (uint64_t)(uintptr_t)a << 30, hi = lo + (1ull << 30);
  uint32_t m4 = lo % 4, m100 = lo % 100, m400 = lo % 400;
  for (uint64_t y = lo; y < hi; y++) {
    uint32_t want = (m4 == 0 && m100 != 0) || m400 == 0;
    if (F((uint32_t)y) != want) { if (y < bad) bad = y; return 0; }
    if (++m4 == 4) m4 = 0; if (++m100 == 100) m100 = 0; if (++m400 == 400) m400 = 0;
  }
  return 0;
}
static int test(fn f) {
  seal();
  if (quick) {           // years near multiples of 100, over the whole range
    for (uint32_t t = 0; t < 3000000; t++) {
      uint32_t y = t < 1000000 ? t : (rnd() / 100 * 100) + rnd() % 5 - 2;
      if (f(y) != ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) { printf("y=%u got %u\n", y, f(y)); return 1; }
    }
    return 0;
  }
  F = f; pthread_t t[4];
  for (uintptr_t i = 0; i < 4; i++) pthread_create(&t[i], 0, part, (void *)i);
  for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
  if (bad != UINT64_MAX) { printf("y=%lu got %u\n", (unsigned long)bad, f(bad)); return 1; }
  return 0;
}
enum { SEGS = 2 * (201 + 3) };
static uint32_t all[SEGS][4096];
static const char *W[] = {"random year"};
static double run(fn f, int w) {
  const uint32_t *ys = all[seg];
  for (int i = 0; i < 4096; i++) sink = ys[i];                  // into the cache first
  uint32_t dep = 0; uint64_t t0 = tick();
  for (int i = 0; i < 4096; i++) dep = f(ys[i] + (dep & 2));   // latency chain
  uint64_t t1 = tick(); sink = dep; return (t1 - t0) / 4096.0;
}
int main(int c, char **v) {
  quick = !strcmp(v[1], "triage"); sealed = !strcmp(v[1], "sealed-bench");
  if (quick || !strcmp(v[1], "test")) return test((fn)load(v[2], "leap_year"));
  // half of the years are multiples of 100, so branches cannot be predicted
  for (int i = 0; i < SEGS * 4096; i++) all[0][i] = rnd() & 1 ? rnd() % 100 * 100 : rnd() % 10000;
  int k = c - 2;  /* c slots: room for k plus one */ void **f = need(c * sizeof *f); const char **names = need(c * sizeof *names);
  for (int i = 0; i < k; i++) f[i] = load(v[i + 2], "leap_year"), names[i] = v[i + 2];
  BENCH(fn, k, f, names, W, 1, 201);
}
