// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* slx-sup.elf: start slx.elf on the PS5 and get Soloist past its one raw Linux
 * system call. Soloist's own code issues mmap with Linux numbering (rax=9) at
 * startup; on the PS5 kernel 9 is link(). We stop the loader at system-call entry
 * (the PS5 kernel re-reads registers after the stop, see tools/ps5probe) and turn
 * that call into the FreeBSD mmap (477) with translated flags, then detach.
 * Soloist's code is never modified.
 *
 * Send this one payload; it sends the embedded slx.elf to elfldr itself. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <machine/reg.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>

#define DIR "/data/soloist"
static FILE* g_log;
static void L(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  char b[512];
  vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  printf("[slx-sup] %s\n", b);
  if (g_log) fprintf(g_log, "%s\n", b), fflush(g_log);
}

extern const uint8_t slx_elf[];
extern const uint8_t slx_elf_end[];
__asm__(".section .rodata\n.global slx_elf\n.global slx_elf_end\n.balign 16\n"
        "slx_elf:\n.incbin \"" SLX_ELF_PATH "\"\nslx_elf_end:\n.previous\n");

static int send_to_elfldr(void) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(9021);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (s < 0 || connect(s, (struct sockaddr*)&a, sizeof a)) return -1;
  const size_t n = (size_t)(slx_elf_end - slx_elf);
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(s, slx_elf + off, n - off);
    if (w <= 0) break;
    off += (size_t)w;
  }
  close(s);
  return off == n ? 0 : -1;
}

static int wait_stop(pid_t pid) {
  int st = 0;
  if (waitpid(pid, &st, 0) != pid) return -1;
  return WIFSTOPPED(st) ? 0 : -1;
}

/* Linux mmap flags -> FreeBSD */
static uint64_t mmap_flags(uint64_t f) {
  uint64_t h = f & 3;
  if (f & 0x10) h |= 0x10;     /* MAP_FIXED */
  if (f & 0x20) h |= 0x1000;   /* MAP_ANONYMOUS -> MAP_ANON */
  if (f & 0x20000) h |= 0x400; /* MAP_STACK */
  return h;
}

int main(void) {
  mkdir(DIR, 0777);
  g_log = fopen(DIR "/sup.log", "w");
  unlink(DIR "/slx.pid");
  unlink(DIR "/sup.attached");
  if (send_to_elfldr()) {
    L("could not send slx.elf to elfldr");
    return 1;
  }
  pid_t pid = -1;
  for (int i = 0; i < 100 && pid < 0; ++i) {
    usleep(100000);
    FILE* f = fopen(DIR "/slx.pid", "r");
    if (f) {
      if (fscanf(f, "%d", &pid) != 1) pid = -1;
      fclose(f);
    }
  }
  if (pid < 0) {
    L("slx did not start (no slx.pid)");
    return 1;
  }
  const pid_t me = getpid();
  const uint64_t authid0 = kernel_get_ucred_authid(me);
  uint8_t caps0[16];
  kernel_get_ucred_caps(me, caps0);
  static const uint8_t allcaps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  kernel_set_ucred_authid(me, 0x4800000000010003ull);
  kernel_set_ucred_caps(me, allcaps);
  if (ptrace(PT_ATTACH, pid, 0, 0) || wait_stop(pid)) {
    L("attach to slx (pid %d) failed: errno %d", pid, errno);
    goto out;
  }
  L("attached to slx pid %d", pid);
  FILE* m = fopen(DIR "/sup.attached", "w");
  if (m) fclose(m);

  int done = 0;
  const time_t deadline = time(0) + 120;
  while (!done && time(0) < deadline) {
    if (ptrace(PT_TO_SCE, pid, (caddr_t)1, 0) || wait_stop(pid)) {
      L("slx went away while traced (errno %d)", errno);
      goto out;
    }
    struct reg r;
    if (ptrace(PT_GETREGS, pid, (caddr_t)&r, 0)) continue;
    /* The guest's Linux mmap: rax 9 with Linux anonymous flags (r10 is kept in the
     * rcx slot at syscall entry). Our own code never issues syscall 9. */
    if (r.r_rax != 9 || !(r.r_rcx & 0x20)) continue;
    L("Linux mmap(addr %#lx, len %#lx, prot %#lx, flags %#lx) at rip %#lx -> FreeBSD mmap", (long)r.r_rdi, (long)r.r_rsi,
      (long)r.r_rdx, (long)r.r_rcx, (long)r.r_rip);
    r.r_rax = 477; /* SYS_mmap */
    r.r_rcx = mmap_flags(r.r_rcx);
    r.r_r10 = r.r_rcx;
    if (r.r_rcx & 0x1000) r.r_r8 = (uint64_t)-1; /* fd -1 for anonymous */
    if (ptrace(PT_SETREGS, pid, (caddr_t)&r, 0)) {
      L("SETREGS failed: errno %d", errno);
      goto out;
    }
    done = 1;
  }
  if (!done) L("no Linux mmap seen within 120 s");
  ptrace(PT_DETACH, pid, (caddr_t)1, 0);
  L("detached; slx continues on its own");
out:
  kernel_set_ucred_authid(me, authid0);
  kernel_set_ucred_caps(me, caps0);
  if (g_log) fclose(g_log);
  return 0;
}
