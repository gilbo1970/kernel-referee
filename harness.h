#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <stddef.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#ifdef __x86_64__
#include <x86intrin.h>
#endif
static int quick, sealed;      // quick: triage: a short version of the tests, in a sealed process
// From here on the process may only print and exit; any other system call kills it. Used to
// run code that is not proven yet. Everything the tests need is allocated before the call.
static void seal(void) {
  if (!quick && !sealed) return;
  static char buf[4096]; setvbuf(stdout, buf, _IOFBF, sizeof buf);
#ifdef __x86_64__
  #define OK(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xC000003E, 1, 0), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    OK(SYS_write), OK(SYS_exit_group), OK(SYS_exit), OK(SYS_fstat), OK(SYS_newfstatat), OK(SYS_brk),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS) };
  struct sock_fprog p = { sizeof f / sizeof *f, f };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) { fprintf(stderr, "cannot seal the process\n"); exit(3); }
#else
  fprintf(stderr, "triage is x86-64 only\n"); exit(3);
#endif
}
static volatile uint64_t sink;
static int seg;
static uint64_t rs = 0x9E3779B97F4A7C15ull;
static inline uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs >> 32; }
#ifdef __x86_64__
static inline uint64_t tick(void) { unsigned a; _mm_lfence(); uint64_t t = __rdtscp(&a); _mm_lfence(); return t; }
#else
static inline uint64_t tick(void) { uint64_t t; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(t)); return t; }
#endif
static void *load(const char *p, const char *s) {
  void *h = dlopen(p, RTLD_NOW), *f = h ? dlsym(h, s) : 0;
  if (!f) { fprintf(stderr, "%s\n", dlerror()); exit(3); }
  return f;
}
static void *need(size_t bytes) { void *p = calloc(1, bytes); if (!p) { fprintf(stderr, "out of memory\n"); exit(3); } return p; }
#define AT(s, w, i, r, k, R) (s)[((size_t)(w) * (k) + (i)) * (R) + (r)]
static int cmpd(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return (x > y) - (x < y); }
// All candidates run in turn inside every round, so drift hits them equally.
// Inputs change on every run (seg), so branch predictors cannot memorize them; within a
// round every candidate gets the same inputs. Reports median TSC ticks per call and the interquartile range.
#define BENCH(T, k, f, names, W, nw, R) do { double *s = need((size_t)(nw) * (k) * (R) * sizeof(double)); seal(); \
  for (int r = -3; r < R; r++) for (int w = 0; w < nw; w++) for (int j = 0; j < k; j++) { \
    int i = (j + r + 3) % k; seg = 2*(r+3); run((T)f[i], w); seg++; double x = run((T)f[i], w); if (r >= 0) AT(s, w, i, r, k, R) = x; } \
  printf("{"); for (int i = 0; i < k; i++) { printf("%s\"%s\":{", i ? "," : "", names[i]); \
    for (int w = 0; w < nw; w++) { qsort(&AT(s, w, i, 0, k, R), R, sizeof(double), cmpd); \
      printf("%s\"%s\":[%.4f,%.4f,%.4f]", w ? "," : "", W[w], AT(s, w, i, R/2, k, R), AT(s, w, i, R/4, k, R), AT(s, w, i, 3*(R)/4, k, R)); } \
    printf("}"); } printf("}\n"); } while (0)
