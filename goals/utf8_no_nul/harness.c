// harness test LIB -> exhaustive short inputs + random tests on guard pages
// harness bench LIB... -> interleaved timing in ticks per byte, JSON
#define _GNU_SOURCE
#include "../../harness.h"
typedef size_t (*fn)(const uint8_t *, size_t);

// Oracle written differently from the contract: decode the code point, then judge it.
static size_t oracle(const uint8_t *b, size_t n) {
  size_t i = 0;
  while (i < n) {
    if (!b[i]) return i;
    int len = b[i] < 0x80 ? 1 : (b[i] >> 5) == 6 ? 2 : (b[i] >> 4) == 14 ? 3 : (b[i] >> 3) == 30 ? 4 : 0;
    if (!len || i + len > n) return i;
    uint32_t cp = len == 1 ? b[i] : b[i] & (0x7F >> len);
    for (int k = 1; k < len; k++) { if ((b[i + k] >> 6) != 2) return i; cp = cp << 6 | (b[i + k] & 63); }
    static const uint32_t least[] = {0, 0, 0x80, 0x800, 0x10000};
    if (cp < least[len] || cp > 0x10FFFF || (cp >= 0xD800 && cp < 0xE000)) return i;
    i += len;
  }
  return n;
}
static uint8_t *put(uint8_t *p, uint32_t c) {
  if (c < 0x80) *p++ = c;
  else if (c < 0x800) *p++ = 0xC0 | c >> 6, *p++ = 0x80 | (c & 63);
  else if (c < 0x10000) *p++ = 0xE0 | c >> 12, *p++ = 0x80 | (c >> 6 & 63), *p++ = 0x80 | (c & 63);
  else *p++ = 0xF0 | c >> 18, *p++ = 0x80 | (c >> 12 & 63), *p++ = 0x80 | (c >> 6 & 63), *p++ = 0x80 | (c & 63);
  return p;
}
static uint32_t anychar(void) {
  static const uint32_t edge[] = {0, 0x7F, 0x80, 0x7FF, 0x800, 0xFFF, 0x1000, 0xCFFF, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x3FFFF, 0x40000, 0xFFFFF, 0x100000, 0x10FFFF};
  uint32_t c;
  switch (rnd() % 6) { case 0: return edge[rnd() % 17]; case 1: return rnd() % 0x80; case 2: return 0x80 + rnd() % 0x780;
    case 3: do c = 0x800 + rnd() % 0xF800; while (c >= 0xD800 && c < 0xE000); return c; case 4: return 0x10000 + rnd() % 0x100000; default: return 'a'; }
}
static int one(fn f, const uint8_t *b, size_t n) {
  size_t want = oracle(b, n), got = f(b, n);
  if (got == want) return 0;
  printf("len=%zu want %zu got %zu near:", n, want, got);
  for (size_t i = want < 4 ? 0 : want - 4; i < n && i < want + 6; i++) printf(" %02x", b[i]);
  printf("\n"); return 1;
}
static int test(fn f) {
  size_t P = 4096, L = 16 * P;
  uint8_t *m = mmap(0, L + 2 * P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mprotect(m + P, L, PROT_READ | PROT_WRITE);
  uint8_t *lo = m + P, *hi = lo + L;
  static const uint8_t B[] = {0, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xF8, 0xFF};
  enum { K = sizeof B };
  seal();
  if (one(f, hi, 0)) return 1;
  // every string of 1 to 3 bytes, right before the guard page
  for (uint32_t x = 0; x < (quick ? 1u << 16 : 1u << 24); x++) {
    hi[-3] = x >> 16; hi[-2] = x >> 8; hi[-1] = x;
    if (one(f, hi - 3, 3) || (x < 1u << 16 && one(f, hi - 2, 2)) || (x < 256 && one(f, hi - 1, 1))) return 1;
  }
  // every 5-byte string of boundary values, at each place of a long buffer in turn
  memset(lo, 'a', L);
  for (size_t n = 0; n < 2000; n++) if (one(f, lo, n)) return 1;      // right after a guard page: no read before the buffer
  for (uint32_t x = 0; x < K * K * K * K * K; x += quick ? 37 : 1) {
    size_t n = 5 + x % 293, at = (x / 7) % (n - 4); uint8_t *b = x & 1 ? hi - n : lo + x % 64;
    uint32_t y = x; for (int k = 0; k < 5; k++) b[at + k] = B[y % K], y /= K;
    int bad = one(f, b, n); memset(b + at, 'a', 5); if (bad) return 1;
  }
  // every two bytes after every kind of open character, and up to two more continuations: all entries of a
  // state machine's table, in the middle of a buffer, where only a wide loop with that table sees them
  static const uint8_t OPEN[][4] = {{0}, {1, 0xC3}, {1, 0xE0}, {1, 0xE1}, {1, 0xED}, {1, 0xF0}, {1, 0xF1}, {1, 0xF4}, {2, 0xE1, 0x80}, {2, 0xF1, 0x80}, {3, 0xF1, 0x80, 0x80}};
  for (uint32_t x = 0; x < 11 * 3 << 16; x += quick ? 13 : 1) {
    const uint8_t *o = OPEN[(x >> 16) % 11]; uint8_t *b = hi - 200, *p = b + 20 + x % 71, *q = p;
    for (int k = 1; k <= o[0]; k++) *q++ = o[k];
    *q++ = x >> 8; *q++ = x; for (uint32_t k = (x >> 16) / 11; k--;) *q++ = 0x80;
    int bad = one(f, b, 200); memset(p, 'a', q - p); if (bad) return 1;
  }
  // an open character, a run of ASCII, and only then the bytes it was waiting for: a loop that skips ASCII blocks must not forget it
  for (int o = 1; o < 11; o++) for (int at = 0; at < 130; at++) for (int gap = 1; gap < 140; gap += quick && gap % 32 && gap % 7 ? 3 : 1) {
    uint8_t *b = hi - 300, *p = b + at, *q = p + OPEN[o][0] + gap; int more = OPEN[o][1] < 0xE0 ? 1 : OPEN[o][1] < 0xF0 ? 2 : 3;
    memcpy(p, OPEN[o] + 1, OPEN[o][0]); memset(q, 0xA0, more - OPEN[o][0] + 1);
    int bad = one(f, b, 300); memset(p, 'a', 150); if (bad) return 1;
  }
  // the same inside long ASCII runs, up to 1.5 KB, where wide loops skip most checks
  for (int t = 0; t < (quick ? 60000 : 1500000); t++) {
    size_t n = 100 + rnd() % 1400, at = rnd() % (n - 4); uint8_t *b = t & 1 ? hi - n : lo + rnd() % 64;
    for (int k = 0; k < 5; k++) b[at + k] = rnd() % 3 ? 'a' : B[rnd() % K];
    int bad = one(f, b, n); memset(b + at, 'a', 5); if (bad) return 1;
  }
  for (int t = 0; t < (quick ? 20000 : 300000); t++) {
    size_t n = t % 16 == 0 ? rnd() % 20000 : rnd() % 500; uint8_t *b = t & 1 ? hi - n : lo + rnd() % 64, *p = b;
    int ascii = rnd() % 4 ? 0 : 90;
    uint8_t tmp[4];
    while (p < b + n) { uint8_t *e = put(tmp, rnd() % 100 < (unsigned)ascii ? 'x' : anychar()); size_t k = e - tmp;
      if (k > (size_t)(b + n - p)) k = b + n - p; memcpy(p, tmp, k); p += k; }
    if (n) switch (rnd() % 5) { case 0: b[rnd() % n] = rnd(); break; case 1: b[rnd() % n] ^= 1u << rnd() % 8; break;
      case 2: b[rnd() % n] = B[rnd() % K]; break; case 3: b[n - 1] = B[rnd() % K]; break; }
    if (b > lo) b[-1] = rnd(); if (b + n < hi) b[n] = 0x80 | rnd() % 64;   // tempt an overread
    if (one(f, b, n)) return 1;
  }
  return 0;
}

// ---- text mixes. "(x)" is shown but not scored. "[x]" is held out: the planner never sees
// it, so it shows whether an improvement is general or only fits the scored mixes.
static uint8_t *word(uint8_t *p, uint32_t base, int letters, int k) { while (k--) p = put(p, rnd() % 6 ? base + rnd() % letters : ' '); return p; }
static uint8_t *mixed(uint8_t *p) { int kind = rnd() % 10;       // words, then a switch of script, as in real text
  if (kind < 5) return word(p, 'a', 26, 20 + rnd() % 100);
  if (kind < 9) return word(p, kind < 7 ? 0x5D0 : 0x3B1, 24, 5 + rnd() % 60);
  for (int k = 1 + rnd() % 4; k--;) p = put(p, 0x1F600 + rnd() % 64); return p; }
static uint8_t *ascii(uint8_t *p) { for (int k = 64; k--;) *p++ = ' ' + rnd() % 95; return p; }
static uint8_t *hebgreek(uint8_t *p) { return word(p, rnd() & 1 ? 0x5D0 : 0x3B1, 24, 5 + rnd() % 60); }
static uint8_t *emoji(uint8_t *p) { return put(p, 0x1F600 + rnd() % 64); }
static uint8_t *longascii(uint8_t *p) { return rnd() & 1 ? word(p, 'a', 26, 400 + rnd() % 600) : hebgreek(p); }
static uint8_t *cjk(uint8_t *p) { for (int k = 5 + rnd() % 30; k--;) p = put(p, 0x4E00 + rnd() % 0x5000); return put(p, 0x3002); }
static uint8_t *cyrillic(uint8_t *p) { p = word(p, 0x430, 32, 3 + rnd() % 80); *p++ = '.'; return p; }
static uint8_t *json(uint8_t *p) { p = word(p, 'a', 26, 5 + rnd() % 20); *p++ = '"'; p = word(p, 0x5D0, 27, 4 + rnd() % 9); *p++ = '"'; return p; }
static uint8_t *arabic(uint8_t *p) { return rnd() % 8 ? word(p, 0x620, 42, 3 + rnd() % 12) : word(p, '0', 10, 1 + rnd() % 6); }
static uint8_t *thai(uint8_t *p) { for (int k = 20 + rnd() % 60; k--;) p = put(p, 0xE01 + rnd() % 58); *p++ = ' '; return p; }
static uint8_t *code(uint8_t *p) { p = word(p, 'a', 26, 60 + rnd() % 400); *p++ = '#'; p = word(p, 0x5D0, 27, 15 + rnd() % 50); *p++ = '\n'; return p; }
enum { SEGS = 2 * (61 + 3), MAXN = 16384, TOTAL = 32768 };
static struct mix { const char *name; int n, error; uint8_t *(*gen)(uint8_t *); uint8_t *data; } M[] = {
  {"ascii", 4096, 0, ascii}, {"mixed", 4096, 0, mixed}, {"late error", 4096, 1, mixed},
  {"hebrew+greek", 4096, 0, hebgreek}, {"emoji", 4096, 0, emoji}, {"long ascii runs", 4096, 0, longascii},
  {"ascii 512 B", 512, 0, ascii}, {"mixed 512 B", 512, 0, mixed}, {"(8-64 B strings)", 0, 0, mixed},
  {"(cjk)", 4096, 0, cjk}, {"(cyrillic)", 2048, 0, cyrillic}, {"[json 1 KB]", 1024, 0, json},
  {"[ascii 1.5 KB]", 1536, 0, ascii}, {"[mixed 16 KB]", 16384, 0, mixed}, {"(hebrew 512 B)", 512, 0, hebgreek},
  {"[arabic]", 4096, 0, arabic}, {"[thai 2 KB]", 2048, 0, thai}, {"[code, hebrew comments]", 8192, 0, code}, {"[greek 700 B]", 700, 0, hebgreek}};
enum { NW = sizeof M / sizeof *M };
static const char *W[NW];
static uint8_t work[2 * TOTAL + 8192] __attribute__((aligned(4096)));
static void fill(struct mix *m) {
  int n = m->n ? m->n : 4096, bufs = m->n ? TOTAL / n : 1; m->data = need((size_t)SEGS * bufs * n);
  uint8_t *t = need(MAXN + 8192);
  for (int k = 0; k < SEGS * bufs; k++) {
    uint8_t *p = t, *b = m->data + (size_t)k * n; while (p < t + n) p = m->gen(p);
    memcpy(b, t, n); size_t ok = oracle(b, n); memset(b + ok, ' ', n - ok);
    static const uint8_t bad[] = {0x80, 0xC0, 0xFF, 0xED, 0xE2}; size_t at = n / 4 + rnd() % (3 * n / 4 - 1);
    if (m->error) b[at] = bad[rnd() % 5], b[at + 1] = 'x';
  }
  free(t);
}
static double run(fn f, int w) {
  struct mix *m = &M[w]; size_t dep = 0, total = 0; uint64_t t0, t1;
  if (!m->n) {
    size_t len[256]; uint8_t *d = m->data + (size_t)seg * 4096; memcpy(work, d, 4096);
    for (int i = 0; i < 256; i++) total += len[i] = 8 + (d[i] * 7 + d[4095 - i] + i) % 57;
    t0 = tick(); for (int i = 0; i < 256; i++) dep = f(work + i * 13 + (dep >> 20), len[i]);
    t1 = tick(); sink = dep; return (double)(t1 - t0) / total;
  }
  int bufs = TOTAL / m->n; uint8_t *b[TOTAL / 512];
  for (int i = 0; i < bufs; i++) { b[i] = work + i * (m->n + 64) + (seg * 7 + i * 13) % 64; memcpy(b[i], m->data + ((size_t)seg * bufs + i) * m->n, m->n); }
  t0 = tick();
  for (int i = 0; i < bufs; i++) dep = f(b[i] + (dep >> 20), m->n), total += dep;
  t1 = tick(); sink = dep; return (double)(t1 - t0) / total;
}
int main(int c, char **v) {
  quick = !strcmp(v[1], "triage"); sealed = !strcmp(v[1], "sealed-bench");
  if (quick || !strcmp(v[1], "test")) return test((fn)load(v[2], "utf8_no_nul"));
  for (int w = 0; w < NW; w++) fill(&M[w]), W[w] = M[w].name;
  int k = c - 2; void **f = need(c * sizeof *f); const char **names = need(c * sizeof *names);
  for (int i = 0; i < k; i++) f[i] = load(v[i + 2], "utf8_no_nul"), names[i] = v[i + 2];
  BENCH(fn, k, f, names, W, NW, 61);
}
