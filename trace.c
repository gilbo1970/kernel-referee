// trace LIB SYMBOL OFFSET... < inputs
// Runs the function with a breakpoint at each of the given addresses and prints the registers whenever
// it gets there (offsets from the start of the library). marks.py guesses loop invariants
// from this and inductive.py proves every guess, so nothing here has to be trusted.
// Input: native-endian u64 records: length, extra argument, then the bytes padded to 8.
// Output: "R length extra" per run, "H offset rax rbx ... r15 slot0 ... slot15" per arrival, "E result".
// Pointers into the buffer are printed as pK, relative to its start; stack slots are at rsp+8k.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#define ROOM (1 << 16)
static void byte(pid_t p, uint64_t at, uint8_t v) {
  ptrace(PTRACE_POKETEXT, p, at, (ptrace(PTRACE_PEEKTEXT, p, at, 0) & ~0xffull) | v);
}
static void print(pid_t p, uint64_t where, struct user_regs_struct *r, uint8_t *buf) {
  uint64_t v[31] = {r->rax, r->rbx, r->rcx, r->rdx, r->rsi, r->rdi, r->rbp, r->r8, r->r9, r->r10, r->r11, r->r12, r->r13, r->r14, r->r15};
  struct iovec a = {v + 15, 128}, b = {(void *)r->rsp, 128}; process_vm_readv(p, &a, 1, &b, 1, 0);
  printf("H %lu", where);
  for (int k = 0; k < 31; k++) { uint64_t d = v[k] - (uint64_t)buf; if (d + ROOM < 3 * ROOM) printf(" p%ld", (long)d); else printf(" %lu", v[k]); }
  printf("\n");
}
int main(int argc, char **argv) {
  void *h = dlopen(argv[1], RTLD_NOW); if (!h) { fprintf(stderr, "%s\n", dlerror()); return 3; }
  uint64_t (*f)(const uint8_t *, uint64_t, uint64_t) = (void *)dlsym(h, argv[2]);
  struct link_map *m; dlinfo(h, RTLD_DI_LINKMAP, &m);
  uint64_t base = m->l_addr, at[4096]; uint8_t code[4096]; int n = argc - 2;
  if (n > 4000) return 4;
  at[0] = (uint64_t)f;                                   // the entry, where the return address is on the stack
  for (int i = 1; i < n; i++) at[i] = base + strtoull(argv[2 + i], 0, 0);
  for (int i = 0; i < n; i++) code[i] = *(uint8_t *)at[i];
  uint8_t *buf = mmap(0, ROOM * 3, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); buf += ROOM;
  uint64_t head[2], hits = 3000000;
  while (fread(head, 8, 2, stdin) == 2) {
    uint64_t len = head[0], extra = head[1];
    if (len > ROOM || fread(buf, 1, (len + 7) & ~7ull, stdin) != ((len + 7) & ~7ull)) return 4;
    printf("R %lu %lu\n", len, extra); fflush(stdout);
    pid_t p = fork();
    if (!p) {                      // no files, no system calls, two seconds of processor time
      struct rlimit two = {2, 2}; setrlimit(RLIMIT_CPU, &two); close_range(0, ~0u, 0);
      ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP);
      prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
      f(buf, len, extra); __builtin_trap();
    }
    int st, seen[4096] = {0}; waitpid(p, &st, 0); uint64_t end = 0;
    for (int i = 0; i < n; i++) byte(p, at[i], 0xcc);
    while (!ptrace(PTRACE_CONT, p, 0, 0) && waitpid(p, &st, 0) == p && WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP) {
      struct user_regs_struct r; ptrace(PTRACE_GETREGS, p, 0, &r); r.rip--;
      int i = 0; while (i < n && at[i] != r.rip) i++;
      if (i == n) break;
      if (i == 0) end = ptrace(PTRACE_PEEKDATA, p, r.rsp, 0), byte(p, end, 0xcc);
      else print(p, at[i] - base, &r, buf);
      if (!hits--) return 0;
      ptrace(PTRACE_SETREGS, p, 0, &r); byte(p, at[i], code[i]);
      if (ptrace(PTRACE_SINGLESTEP, p, 0, 0) || waitpid(p, &st, 0) != p || !WIFSTOPPED(st)) break;
      if (++seen[i] < 40) byte(p, at[i], 0xcc);             // enough of this one
    }
    struct user_regs_struct r;
    if (WIFSTOPPED(st) && !ptrace(PTRACE_GETREGS, p, 0, &r) && r.rip - 1 == end) printf("E %llu\n", r.rax); else printf("X\n");
    if (WIFSIGNALED(st)) return 5;                         // out of time: an endless loop
    kill(p, SIGKILL); waitpid(p, &st, 0);
  }
  return 0;
}
