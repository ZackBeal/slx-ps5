// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* slx: run an unmodified Linux x86-64 program (Spotify Soloist) on FreeBSD/PS5.
 *
 * Loads the ELF itself, gives every guest thread a glibc-layout TCB in %fs, and
 * routes each imported libc symbol through a stub (tramp.S) that switches %fs to
 * the host for the duration of the call. Implementations live in shims.c; an
 * import with no implementation stops the program and names itself, so each run
 * shows the next thing to write. The guest's code is never modified.
 *
 *   slx /path/to/soloist [args...]
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <signal.h>
#include <ucontext.h>
#include <poll.h>
#include <sched.h>
#include <sys/event.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <machine/sysarch.h>
#endif

#include "slx.h"
#ifdef SLX_PS5
#include "platform/ps5_dns.h"
#endif
#include "shims.h"

#ifndef SLX_VERSION
#define SLX_VERSION "unknown"
#endif

/* ------------------------------------------------------------------ logging */
int slx_verbose;
void slx_log(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "[slx] ");
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
}

/* ------------------------------------------------------------------ guest image */
slx_image g_img;

static void die(const char* what) {
  slx_log("fatal: %s (errno %d)", what, errno);
  exit(127);
}

static void load_image(const char* path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) die("open guest");
  struct stat st;
  fstat(fd, &st);
  uint8_t* file = mmap(0, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (file == MAP_FAILED) die("map guest file");
  const Elf64_Ehdr* eh = (const Elf64_Ehdr*)file;
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) || eh->e_machine != EM_X86_64 || eh->e_type != ET_DYN)
    die("not an x86-64 PIE");
  const Elf64_Phdr* ph = (const Elf64_Phdr*)(file + eh->e_phoff);
  uint64_t span = 0;
  for (int i = 0; i < eh->e_phnum; ++i)
    if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr + ph[i].p_memsz > span) span = ph[i].p_vaddr + ph[i].p_memsz;
  span = (span + 0xfff) & ~0xfffull;
#ifdef SLX_PS5
  span = (span + 0x3fff) & ~0x3fffull; /* PS5 pages are 16 KiB */
  uint8_t* base = mmap(0, span, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (base == MAP_FAILED) die("reserve guest span");
#else
  uint8_t* base = mmap(0, span, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (base == MAP_FAILED) die("reserve guest span");
#endif
  for (int i = 0; i < eh->e_phnum; ++i) {
    const Elf64_Phdr* p = &ph[i];
    if (p->p_type == PT_LOAD) memcpy(base + p->p_vaddr, file + p->p_offset, p->p_filesz);
    if (p->p_type == PT_DYNAMIC) g_img.dyn = (Elf64_Dyn*)(base + p->p_vaddr);
    if (p->p_type == PT_TLS) {
      g_img.tls_image = base + p->p_vaddr;
      g_img.tls_filesz = p->p_filesz;
      g_img.tls_memsz = p->p_memsz;
      g_img.tls_align = p->p_align;
    }
    if (p->p_type == PT_GNU_RELRO) g_img.relro = p, g_img.relro_copy = *p;
  }
  g_img.file = file;
  g_img.path = path;
  g_img.file_size = (size_t)st.st_size;
  g_img.base = base;
  g_img.span = span;
  g_img.entry = base + eh->e_entry;
  g_img.ehdr = eh;
  g_img.phdr = ph;
  slx_log("guest %s mapped at %p (%llu MB), TLS %llu/%llu align %llu", path, base,
          (unsigned long long)(span >> 20), (unsigned long long)g_img.tls_filesz,
          (unsigned long long)g_img.tls_memsz, (unsigned long long)g_img.tls_align);
}

/* ------------------------------------------------------------------ imports */
void* slx_impl[SLX_MAX_IMPORTS]; /* read by tramp.S */
const char* slx_import_name[SLX_MAX_IMPORTS];
static int g_nimports;
static uint8_t* g_stubs;
extern void slx_import_entry(void);

static void unimplemented(void) {
  slx_tcb* t = slx_cur();
  const unsigned i = t ? (unsigned)t->idx : 0;
  slx_log("UNIMPLEMENTED import #%u: %s", i, i < (unsigned)g_nimports ? slx_import_name[i] : "?");
  _exit(126);
}

static int import_index(const char* name) {
  for (int i = 0; i < g_nimports; ++i)
    if (!strcmp(slx_import_name[i], name)) return i;
  if (g_nimports == SLX_MAX_IMPORTS) die("too many imports");
  slx_import_name[g_nimports] = name;
  return g_nimports++;
}

/* Stub i (32 bytes): mov $i, %r11d; jmp *0(%rip); .quad slx_import_entry */
static void* stub_addr(int i) { return g_stubs + (size_t)i * 32; }

static void build_stubs(void) {
  const size_t sz = SLX_MAX_IMPORTS * 32;
  g_stubs = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (g_stubs == MAP_FAILED) die("stub memory");
  const uint64_t entry = (uint64_t)(uintptr_t)slx_import_entry;
  for (int i = 0; i < SLX_MAX_IMPORTS; ++i) {
    uint8_t* s = stub_addr(i);
    memset(s, 0xcc, 32);
    s[0] = 0x41, s[1] = 0xbb;
    memcpy(s + 2, &i, 4);
    s[6] = 0xff, s[7] = 0x25;
    memset(s + 8, 0, 4);
    memcpy(s + 12, &entry, 8);
  }
  if (mprotect(g_stubs, sz, PROT_READ | PROT_EXEC)) die("protect stubs");
}

void* slx_find_raw(const char* name) {
  for (size_t i = 0; i < slx_raw_imports_count; ++i)
    if (!strcmp(slx_raw_imports[i].name, name)) return slx_raw_imports[i].fn;
  return 0;
}

static pthread_mutex_t g_stub_mx = PTHREAD_MUTEX_INITIALIZER;
void* slx_stub_for(const char* name, void* host_fn) {
  pthread_mutex_lock(&g_stub_mx);
  const int i = import_index(strdup(name));
  slx_impl[i] = host_fn;
  pthread_mutex_unlock(&g_stub_mx);
  return stub_addr(i);
}

static uint64_t resolve(const Elf64_Sym* sym, const char* name) {
  void* data = slx_data_symbol(name);
  if (data) return (uint64_t)(uintptr_t)data;
  void* raw = slx_find_raw(name);
  if (raw) return (uint64_t)(uintptr_t)raw; /* runs on the guest side directly */
  void* f = slx_find_impl(name);
  if (!f && ELF64_ST_BIND(sym->st_info) == STB_WEAK) return 0; /* optional: leave NULL */
  const int i = import_index(name);
  slx_impl[i] = f ? f : (void*)unimplemented;
  return (uint64_t)(uintptr_t)stub_addr(i);
}

static void relocate(void) {
  const char* strtab = 0;
  const Elf64_Sym* symtab = 0;
  const Elf64_Rela *rela = 0, *jmprel = 0;
  size_t relasz = 0, pltsz = 0;
  for (const Elf64_Dyn* d = g_img.dyn; d->d_tag != DT_NULL; ++d) {
    void* p = g_img.base + d->d_un.d_ptr;
    switch (d->d_tag) {
      case DT_STRTAB: strtab = p; break;
      case DT_SYMTAB: symtab = p; break;
      case DT_RELA: rela = p; break;
      case DT_RELASZ: relasz = d->d_un.d_val; break;
      case DT_JMPREL: jmprel = p; break;
      case DT_PLTRELSZ: pltsz = d->d_un.d_val; break;
      case DT_INIT: g_img.init = p; break;
      case DT_INIT_ARRAY: g_img.init_array = p; break;
      case DT_INIT_ARRAYSZ: g_img.init_count = d->d_un.d_val / 8; break;
      case DT_FINI_ARRAY: g_img.fini_array = p; break;
      case DT_FINI_ARRAYSZ: g_img.fini_count = d->d_un.d_val / 8; break;
    }
  }
  g_img.strtab = strtab, g_img.symtab = symtab;
  const Elf64_Rela* sets[2] = {rela, jmprel};
  const size_t counts[2] = {relasz / sizeof(Elf64_Rela), pltsz / sizeof(Elf64_Rela)};
  unsigned nrel = 0, nsym = 0;
  for (int k = 0; k < 2; ++k) {
    for (size_t j = 0; sets[k] && j < counts[k]; ++j) {
      const Elf64_Rela* r = &sets[k][j];
      uint64_t* where = (uint64_t*)(g_img.base + r->r_offset);
      const uint32_t type = ELF64_R_TYPE(r->r_info), si = ELF64_R_SYM(r->r_info);
      const Elf64_Sym* s = &symtab[si];
      const char* name = strtab + s->st_name;
      switch (type) {
        case R_X86_64_RELATIVE:
          *where = (uint64_t)(uintptr_t)g_img.base + (uint64_t)r->r_addend;
          ++nrel;
          break;
        case R_X86_64_GLOB_DAT:
        case R_X86_64_JUMP_SLOT:
        case R_X86_64_64: {
          uint64_t v;
          if (s->st_shndx != SHN_UNDEF)
            v = (uint64_t)(uintptr_t)g_img.base + s->st_value; /* the guest's own symbol */
          else
            v = resolve(s, name);
          if (type == R_X86_64_64) v += (uint64_t)r->r_addend;
          *where = v;
          ++nsym;
          break;
        }
        default:
          slx_log("unsupported relocation type %u for %s", type, name);
          exit(127);
      }
    }
  }
  int unimpl = 0;
  for (int i = 0; i < g_nimports; ++i) unimpl += slx_impl[i] == (void*)unimplemented;
  slx_log("relocated: %u relative, %u symbolic; %d imports (%d not implemented yet)", nrel, nsym,
          g_nimports, unimpl);
  if (slx_verbose)
    for (int i = 0; i < g_nimports; ++i)
      if (slx_impl[i] == (void*)unimplemented) slx_log("  todo: %s", slx_import_name[i]);
}

#ifdef SLX_PS5
#include <ps5/kernel.h>
#endif
static void protect_segments(void) {
#ifdef SLX_PS5
  /* PS5 pages are 16 KiB but the ELF's segments are 4 KiB aligned: give each 16 KiB
   * page the union of what its segments need. Only the pages where code and data meet
   * end up RWX; pure code pages are RX; everything else stays RW. */
  const uint64_t pg = 0x4000, npages = g_img.span / pg;
  uint8_t* need = calloc(npages, 1); /* bit 1: exec, bit 2: write */
  for (int i = 0; i < g_img.ehdr->e_phnum; ++i) {
    const Elf64_Phdr* p = &g_img.phdr[i];
    if (p->p_type != PT_LOAD) continue;
    const uint8_t f = (p->p_flags & PF_X ? 1 : 0) | (p->p_flags & PF_W ? 2 : 0);
    for (uint64_t q = p->p_vaddr / pg; q <= (p->p_vaddr + p->p_memsz - 1) / pg && q < npages; ++q) need[q] |= f;
  }
  unsigned rx = 0, rwx = 0;
  for (uint64_t q = 0; q < npages;) {
    uint64_t e = q;
    while (e < npages && need[e] == need[q]) ++e;
    if (need[q] & 1) {
      const int prot = PROT_READ | PROT_EXEC | (need[q] & 2 ? PROT_WRITE : 0);
      if (mprotect(g_img.base + q * pg, (e - q) * pg, prot)) die("protect pages");
      if (need[q] & 2) rwx += (unsigned)(e - q); else rx += (unsigned)(e - q);
    }
    q = e;
  }
  free(need);
  const uint64_t init_page = g_img.init ? ((uint64_t)(uintptr_t)g_img.init & ~0x3fffull) : 0;
  slx_log("PS5: %u code pages RX, %u shared pages RWX (16 KiB); protection of entry page %d, .init page %d", rx, rwx,
          kernel_get_vmem_protection(getpid(), (intptr_t)((uint64_t)(uintptr_t)g_img.entry & ~0x3fffull), 4096),
          init_page ? kernel_get_vmem_protection(getpid(), (intptr_t)init_page, 4096) : -1);
  return;
#endif
  const Elf64_Ehdr* eh = g_img.ehdr;
  for (int i = 0; i < eh->e_phnum; ++i) {
    const Elf64_Phdr* p = &g_img.phdr[i];
    if (p->p_type != PT_LOAD) continue;
    uint64_t a = p->p_vaddr & ~0xfffull, e = (p->p_vaddr + p->p_memsz + 0xfff) & ~0xfffull;
    int prot = (p->p_flags & PF_R ? PROT_READ : 0) | (p->p_flags & PF_W ? PROT_WRITE : 0) |
               (p->p_flags & PF_X ? PROT_EXEC : 0);
    if (mprotect(g_img.base + a, e - a, prot)) die("protect segment");
  }
  if (g_img.relro) {
    uint64_t a = g_img.relro_copy.p_vaddr & ~0xfffull;
    uint64_t e = (g_img.relro_copy.p_vaddr + g_img.relro_copy.p_memsz) & ~0xfffull;
    if (e > a) mprotect(g_img.base + a, e - a, PROT_READ);
  }
}

/* ------------------------------------------------------------------ threads */
static __thread slx_tcb* t_cur;
#define MAX_TCBS 1024
static slx_tcb* volatile g_tcbs[MAX_TCBS];
slx_tcb* slx_tcb_from_fsbase(uint64_t fsbase) {
  for (int i = 0; i < MAX_TCBS; ++i)
    if ((uint64_t)(uintptr_t)g_tcbs[i] == fsbase && fsbase) return g_tcbs[i];
  return 0;
}
void slx_free_tcb(slx_tcb* t) {
  for (int i = 0; i < MAX_TCBS; ++i)
    if (g_tcbs[i] == t) g_tcbs[i] = 0;
  if (t_cur == t) t_cur = 0;
  free(t->block);
}
slx_tcb* slx_cur(void) { return t_cur; }

uint64_t slx_host_fsbase(void) {
  uint64_t b = 0;
#ifdef __FreeBSD__
  sysarch(AMD64_GET_FSBASE, &b);
#endif
  return b;
}

slx_tcb* slx_new_tcb(void) {
  const size_t tls = (g_img.tls_memsz + g_img.tls_align - 1) & ~(g_img.tls_align - 1);
  uint8_t* blk = aligned_alloc(64, tls + sizeof(slx_tcb) + 64);
  memset(blk, 0, tls + sizeof(slx_tcb) + 64);
  slx_tcb* t = (slx_tcb*)(blk + tls);
  memcpy((uint8_t*)t - tls, g_img.tls_image, g_img.tls_filesz);
  t->self = t;
  t->self2 = t;
  arc4random_buf(&t->stack_guard, sizeof t->stack_guard);
  t->stack_guard &= ~0xffull; /* glibc: low byte zero */
  arc4random_buf(&t->pointer_guard, sizeof t->pointer_guard);
  t->host_fs = slx_host_fsbase();
  t->block = blk;
  t_cur = t;
  for (int i = 0; i < MAX_TCBS; ++i) {
    slx_tcb* z = 0;
    if (__atomic_compare_exchange_n(&g_tcbs[i], &z, t, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) break;
  }
  return t;
}

static int64_t g_slow_ns = -1;
static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
/* Trace writes use a raw fd + write(2), not FILE* / fprintf. Two reasons:
 * (1) issue #1 showed trace.txt empty after a crash because slx_post_call is
 *     the only place that wrote and the fatal import never returned. Writing
 *     from slx_pre_call too must stay cheap so we do not break the thing
 *     being diagnosed (Spotify Connect mDNS responder is timing-sensitive;
 *     fprintf + a shared mutex measurably slows Soloist to where the device
 *     disappears from phones). write(2) of a <PIPE_BUF payload on a regular
 *     file is atomic across threads on Linux/FreeBSD, so no mutex is needed.
 * (2) write() is unbuffered, so nothing is lost at _exit or SIG_DFL re-raise. */
static int g_trace_fd = -1;
/* write-with-retry so EINTR / short writes do not silently truncate a trace
 * line; errno is preserved by the caller (slx_pre_call / slx_post_call). */
static void trace_line(const char* s, int n) {
  if (g_trace_fd < 0) return;
  while (n > 0) {
    const ssize_t w = write(g_trace_fd, s, (size_t)n);
    if (w < 0) { if (errno == EINTR) continue; return; }
    if (w == 0) return;
    s += w; n -= (int)w;
  }
}
/* snprintf the format body (no \n), truncate to leave room for "\n", append it.
 * Guarantees every emitted record ends on a newline, even when a long import
 * name would have filled the buffer and dropped the terminator. */
static int format_trace(char* buf, int cap, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, (size_t)(cap - 1), fmt, ap);
  va_end(ap);
  if (n < 0) return 0;
  if (n > cap - 2) n = cap - 2;
  buf[n++] = '\n';
  return n;
}
void slx_pre_call(void) {
  slx_tcb* t = t_cur;
  if (g_slow_ns > 0) t->call_start_ns = now_ns();
  errno = slx_errno_to_host(t->guest_errno);
  /* Trace writes live in slx_post_call only. Soloist calls ~1M imports during
   * init, so writing on every pre_call AND post_call doubles the syscall load
   * and stalls the Spotify Connect mDNS responder enough for the device to
   * disappear from phones (live test, 2026-12-12). post_call alone still
   * records the trail up to a crash site; the specific faulting import is
   * named by slx.log's CRASH report (last-import + side[] frames). */
}
void slx_trace_to(const char* path) {
  if (g_trace_fd >= 0) { close(g_trace_fd); g_trace_fd = -1; }
  if (path) g_trace_fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
}
slx_tcb* slx_post_call(uint64_t rax) {
  slx_tcb* t = t_cur;
  const int e = errno;
  t->guest_errno = slx_errno_to_linux(e);
  if (g_slow_ns > 0 && t->call_start_ns) {
    const uint64_t d = now_ns() - t->call_start_ns;
    if ((int64_t)d > g_slow_ns)
      slx_log("slow call: %s took %.1f ms (thread tcb %p)", t->idx < SLX_MAX_IMPORTS && slx_import_name[t->idx] ? slx_import_name[t->idx] : "?",
              d / 1e6, (void*)t);
    errno = e;
  }
  if (g_trace_fd >= 0) {
    char buf[160];
    const int n = format_trace(buf, sizeof buf, "%p %s -> 0x%llx errno %d", (void*)t,
                               t->idx < SLX_MAX_IMPORTS && slx_import_name[t->idx] ? slx_import_name[t->idx] : "?",
                               (unsigned long long)rax, t->guest_errno);
    trace_line(buf, n);
    errno = e;
  }
  return t;
}

/* Address of a symbol the guest exports (from its .dynsym), or NULL. */
void* slx_guest_sym(const char* name) {
  const Elf64_Ehdr* eh = g_img.ehdr;
  const Elf64_Shdr* sh = (const Elf64_Shdr*)(g_img.file + eh->e_shoff);
  for (int i = 0; i < eh->e_shnum; ++i) {
    if (sh[i].sh_type != SHT_DYNSYM) continue;
    const Elf64_Sym* sy = (const Elf64_Sym*)(g_img.file + sh[i].sh_offset);
    const char* str = (const char*)(g_img.file + sh[sh[i].sh_link].sh_offset);
    for (size_t k = 0; k < sh[i].sh_size / sizeof *sy; ++k)
      if (sy[k].st_shndx != SHN_UNDEF && !strcmp(str + sy[k].st_name, name)) return g_img.base + sy[k].st_value;
  }
  return 0;
}

/* ------------------------------------------------------------------ crash report */
static slx_tcb* g_crash_tcb; /* set by crash_handler: the guest TCB that was active, if any */
void slx_crash_report(int sig, siginfo_t* si, void* ucv) {
  /* Record the kernel-provided sig/si/uc pointers immediately, before any other
   * work can corrupt them. Also flush so this line is on disk even if a later
   * step in the report faults. */
  slx_log("CRASH enter sig=%d si=%p uc=%p", sig, (void*)si, ucv);
  fflush(stderr);
  ucontext_t* uc = ucv;
  const uint64_t rip = uc ? (uint64_t)uc->uc_mcontext.mc_rip : 0, rsp = uc ? (uint64_t)uc->uc_mcontext.mc_rsp : 0;
  slx_tcb* t = g_crash_tcb;
  const int in_guest = rip >= (uint64_t)(uintptr_t)g_img.base && rip < (uint64_t)(uintptr_t)g_img.base + g_img.span;
  char where[96];
  if (in_guest) snprintf(where, sizeof where, "soloist+0x%llx", (unsigned long long)(rip - (uint64_t)(uintptr_t)g_img.base));
  else {
    Dl_info di;
    if (dladdr((void*)rip, &di) && di.dli_sname) snprintf(where, sizeof where, "%s+0x%llx", di.dli_sname, (unsigned long long)(rip - (uint64_t)(uintptr_t)di.dli_saddr));
    else snprintf(where, sizeof where, "host %p", (void*)rip);
  }
  slx_log("CRASH signal %d addr %p at %s, rsp %p, %%fs %s", sig, si ? si->si_addr : 0, where, (void*)rsp,
          t ? "guest TCB" : "host");
  slx_tcb* g = t ? t : slx_cur();
  if (g && g->idx < SLX_MAX_IMPORTS) slx_log("  last import on this thread: %s (side-stack depth %llu)",
                                             slx_import_name[g->idx] ? slx_import_name[g->idx] : "?", (unsigned long long)g->depth);
  if (g) {
    const uint64_t d = g->depth > SLX_SIDE_STACK ? SLX_SIDE_STACK : g->depth;
    for (uint64_t i = 0; i < d; ++i) {
      const uint64_t ra = g->side[i];
      const uint64_t base = (uint64_t)(uintptr_t)g_img.base;
      if (ra >= base && ra < base + g_img.span)
        slx_log("  side[%llu] -> soloist+0x%llx", (unsigned long long)i, (unsigned long long)(ra - base));
      else
        slx_log("  side[%llu] -> host %p", (unsigned long long)i, (void*)ra);
    }
  }
  if (uc) {
    const uint64_t* sp = (const uint64_t*)rsp;
    for (int i = 0; i < 24; ++i) {
      const uint64_t v = sp[i];
      if (v >= (uint64_t)(uintptr_t)g_img.base && v < (uint64_t)(uintptr_t)g_img.base + g_img.span)
        slx_log("  stack[%d] -> soloist+0x%llx", i, (unsigned long long)(v - (uint64_t)(uintptr_t)g_img.base));
    }
    slx_log("  rax %llx rbx %llx rcx %llx rdx %llx rdi %llx rsi %llx", (unsigned long long)uc->uc_mcontext.mc_rax,
            (unsigned long long)uc->uc_mcontext.mc_rbx, (unsigned long long)uc->uc_mcontext.mc_rcx,
            (unsigned long long)uc->uc_mcontext.mc_rdx, (unsigned long long)uc->uc_mcontext.mc_rdi,
            (unsigned long long)uc->uc_mcontext.mc_rsi);
  }
  fflush(stderr);
  /* g_trace_fd writes are unbuffered (write(2) direct to kernel), nothing to flush. */
  signal(sig, SIG_DFL);
}
uint64_t slx_raw_get_fs(void) {
  uint64_t b = 0;
  __asm__ volatile("syscall" : "+a"(*(uint64_t[]){165}) : "D"(128 /* AMD64_GET_FSBASE */), "S"(&b) : "rcx", "r11", "memory");
  return b;
}
static void crash_handler(int sig, siginfo_t* si, void* uc) {
  /* may arrive with the guest's %fs: get the host's back before touching libc.
   * Read the live %fs (the PS5's saved context isn't reliable for this). */
  slx_tcb* t = slx_tcb_from_fsbase(slx_raw_get_fs());
  if (t) {
    const uint64_t hb = t->host_fs;
    __asm__ volatile("syscall" ::"a"(165), "D"(129), "S"(&hb) : "rcx", "r11", "memory");
  }
  g_crash_tcb = t;
  slx_crash_report(sig, si, uc);
}
static void install_crash_handlers(void) {
  static uint8_t altstack[65536];
  stack_t ss = {.ss_sp = altstack, .ss_size = sizeof altstack, .ss_flags = 0};
  sigaltstack(&ss, 0);
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = crash_handler;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
  sigaction(SIGSEGV, &sa, 0);
  sigaction(SIGBUS, &sa, 0);
  sigaction(SIGILL, &sa, 0);
  sigaction(SIGFPE, &sa, 0);
}

/* ------------------------------------------------------------------ start */
extern void slx_enter_guest(void* entry, void* tcb, void* sp) __attribute__((noreturn));

static void start_guest(int argc, char** argv) {
  /* Linux process stack: argc, argv..., NULL, envp..., NULL, auxv pairs, AT_NULL */
  const size_t stack_size = 8u << 20;
  uint8_t* stk = mmap(0, stack_size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (stk == MAP_FAILED) die("guest stack");
  extern char** environ;
  int envc = 0;
  while (environ[envc]) ++envc;
  static uint8_t random16[16];
  arc4random_buf(random16, sizeof random16);
  const uint64_t aux[][2] = {{6, 4096},                                  /* AT_PAGESZ */
                             {25, (uint64_t)(uintptr_t)random16},        /* AT_RANDOM */
                             {23, 0},                                    /* AT_SECURE */
                             {9, (uint64_t)(uintptr_t)g_img.entry},      /* AT_ENTRY */
                             {0, 0}};
  size_t words = 1 + (size_t)argc + 1 + (size_t)envc + 1 + 2 * (sizeof aux / sizeof aux[0]);
  uint64_t* sp = (uint64_t*)(stk + stack_size - 4096);
  sp -= words;
  sp = (uint64_t*)((uintptr_t)sp & ~0xfull);
  uint64_t* w = sp;
  *w++ = (uint64_t)argc;
  for (int i = 0; i < argc; ++i) *w++ = (uint64_t)(uintptr_t)argv[i];
  *w++ = 0;
  for (int i = 0; i < envc; ++i) *w++ = (uint64_t)(uintptr_t)environ[i];
  *w++ = 0;
  memcpy(w, aux, sizeof aux);
  slx_auxv = (const uint64_t*)w;
  slx_tcb* t = slx_new_tcb();
  slx_log("entering guest at %p (tcb %p, stack %p)", g_img.entry, (void*)t, (void*)sp);
  slx_enter_guest(g_img.entry, t, sp);
}

static char g_self_dir[1024];
const char* slx_self_dir(void) { return g_self_dir; }
void slx_on_clean_exit(void) {
#ifdef SLX_PS5
  unlink("/data/soloist/slx.pid"); /* a watchdog restarts us only if this outlives the process */
#endif
}

#ifdef SLX_PS5
/* elfldr passes no arguments: read them from SLX_DIR/slx.conf, one per line:
 *   exe=/data/soloist/soloist      the Linux program
 *   arg=-n                          each argument (repeat)
 *   env=HOME=/data/soloist          environment (repeat)
 *   stdin=/data/soloist/key.txt     optional: feed a file as standard input
 *   log=/data/soloist/slx.log       stdout+stderr go here
 *   supervised=1                    wait for slx-sup.elf to attach first */
#define SLX_DIR "/data/soloist"
static int g_supervised;
static char** read_conf(int* argc_out) {
  static char* av[64];
  int ac = 0;
  av[ac++] = "slx";
  FILE* f = fopen(SLX_DIR "/slx.conf", "r");
  if (!f) return 0;
  char line[1024];
  while (fgets(line, sizeof line, f) && ac < 62) {
    line[strcspn(line, "\r\n")] = 0;
    char* eq = strchr(line, '=');
    if (!eq || line[0] == '#') continue;
    *eq = 0;
    const char* k = line;
    char* v = strdup(eq + 1);
    if (!strcmp(k, "exe")) av[1] = v, ac = ac < 2 ? 2 : ac;
    else if (!strcmp(k, "arg")) { if (ac < 2) ac = 2; av[ac++] = v; }
    else if (!strcmp(k, "env")) { char* e = strchr(v, '='); if (e) { *e = 0; setenv(v, e + 1, 1); } }
    else if (!strcmp(k, "stdin")) { int fd = open(v, O_RDONLY); if (fd >= 0) dup2(fd, 0), close(fd); }
    else if (!strcmp(k, "log")) { int fd = open(v, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd >= 0) dup2(fd, 1), dup2(fd, 2), close(fd); }
    else if (!strcmp(k, "supervised")) g_supervised = atoi(v);
  }
  fclose(f);
  av[ac] = 0;
  *argc_out = ac;
  return av[1] ? av : 0;
}
/* One-shot key setup: SLX_DIR/api-key.txt (the user's Soloist API key) -> `soloist
 * setup-api-key [--data-dir <the conf's>]` with the file as standard input; Soloist saves the
 * key in its data dir and exits. The file is removed as soon as it is open, so the key isn't
 * left lying around (a failed setup means uploading it again; Soloist's answer is in the log). */
static void api_key_setup(int* argc, char*** argv) {
  int fd = open(SLX_DIR "/api-key.txt", O_RDONLY);
  if (fd < 0) return;
  unlink(SLX_DIR "/api-key.txt");
  dup2(fd, 0);
  close(fd);
  char** in = *argv;
  const char* dataDir = 0;
  for (int i = 2; i + 1 < *argc; ++i)
    if (!strcmp(in[i], "--data-dir") || !strcmp(in[i], "-D")) dataDir = in[i + 1];
  static char* av[8];
  int ac = 0;
  av[ac++] = in[0];
  av[ac++] = in[1];
  av[ac++] = "setup-api-key";
  if (dataDir) av[ac++] = "--data-dir", av[ac++] = (char*)dataDir;
  av[ac] = 0;
  *argc = ac;
  *argv = av;
  slx_log("api-key.txt found (now removed): running setup-api-key%s%s, then exiting", dataDir ? " --data-dir " : "",
          dataDir ? dataDir : "");
}
static void* quit_watcher(void* arg) {
  (void)arg;
  unlink(SLX_DIR "/quit");
  for (;;) {
    sleep(1);
    if (access(SLX_DIR "/quit", F_OK) == 0) {
      unlink(SLX_DIR "/quit");
      unlink(SLX_DIR "/slx.pid");
      slx_log("quit file seen: stopping");
      _exit(0);
    }
  }
  return 0;
}
static void start_quit_watcher(void) {
  FILE* p = fopen(SLX_DIR "/slx.pid", "w");
  if (p) fprintf(p, "%d\n", getpid()), fclose(p);
  pthread_t th;
  pthread_create(&th, 0, quit_watcher, 0);
  pthread_detach(th);
}
static void wait_for_supervisor(void) {
  for (int i = 0; i < 150; ++i) {
    if (access(SLX_DIR "/sup.attached", F_OK) == 0) { slx_log("supervisor attached"); return; }
    usleep(100000);
  }
  slx_log("no supervisor after 15 s: starting anyway (Soloist's raw mmap will fail)");
}
#endif

int main(int argc, char** argv) {
#ifdef SLX_PS5
  setvbuf(stdout, 0, _IOLBF, 0);
  if (argc < 2) {
    char** av = read_conf(&argc);
    if (!av) return 2;
    argv = av;
    api_key_setup(&argc, &argv);
  }
  snprintf(g_self_dir, sizeof g_self_dir, "%s", SLX_DIR);
  start_quit_watcher(); /* touch SLX_DIR/quit (e.g. over FTP) to stop */
  setvbuf(stderr, 0, _IONBF, 0);
#else
  {
    char full[1024];
    if (realpath(argv[0], full)) {
      char* sl = strrchr(full, '/');
      if (sl) *sl = 0;
      snprintf(g_self_dir, sizeof g_self_dir, "%s", full);
    } else {
      snprintf(g_self_dir, sizeof g_self_dir, ".");
    }
  }
#endif
  if (argc < 2) {
    fprintf(stderr, "usage: slx /path/to/linux-program [args...]\n");
    return 2;
  }
  slx_verbose = getenv("SLX_VERBOSE") != NULL;
  if (getenv("SLX_SLOWCALLS")) g_slow_ns = (int64_t)(atof(getenv("SLX_SLOWCALLS")) * 1e6);
  if (getenv("SLX_TRACE")) slx_trace_to(getenv("SLX_TRACE"));
  slx_log("slx %s", SLX_VERSION);
#ifdef SLX_PS5
  { /* no SLX_DNS (or "auto"): the console's own DNS server */
    const char* d = getenv("SLX_DNS");
    if (!d || !*d || !strcmp(d, "auto")) {
      char ip[16];
      if (sr_console_dns(ip)) {
        setenv("SLX_DNS", ip, 1);
        slx_log("dns: %s (from the console's network settings)", ip);
      } else {
        unsetenv("SLX_DNS");
        slx_log("dns: none in the console's network settings: set env=SLX_DNS=<router> in slx.conf");
      }
    }
  }
#endif
  load_image(argv[1]);
  build_stubs();
  relocate();
  protect_segments();
#ifdef SLX_PS5
  if (getenv("SLX_BENCH")) { /* cost of the per-call pieces on this console */
    struct timespec t0, t1;
    uint64_t fb = slx_host_fsbase();
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 2000; ++i) __asm__ volatile("syscall" : "+a"(*(uint64_t[]){165}) : "D"(129), "S"(&fb) : "rcx", "r11", "memory");
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const double set_us = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 2000 / 1e3;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 2000; ++i) (void)slx_raw_get_fs();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const double get_us = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 2000 / 1e3;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    volatile uint64_t sink = 0;
    for (int i = 0; i < 2000; ++i) sink += (uint64_t)(uintptr_t)slx_cur();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const double tls_us = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 2000 / 1e3;
    slx_log("bench: sysarch SET_FSBASE %.2f us, GET_FSBASE %.2f us, emulated TLS read %.3f us", set_us, get_us, tls_us);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 50; ++i) { fprintf(stdout, "[slx] bench line %d\n", i); fflush(stdout); }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    slx_log("bench: log line + fflush to the log file %.2f ms", ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 50 / 1e6);
    int fd = open("/dev/null", O_WRONLY);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 50; ++i) (void)!write(fd, "x\n", 2);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    close(fd);
    {
      time_t now = time(0);
      struct tm tmv;
      char tb[64];
#define BENCH(label, ...) do { clock_gettime(CLOCK_MONOTONIC, &t0); for (int i = 0; i < 20; ++i) { __VA_ARGS__; } \
      clock_gettime(CLOCK_MONOTONIC, &t1); \
      slx_log("bench: %s %.3f ms", label, ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 20 / 1e6); } while (0)
      BENCH("localtime_r", localtime_r(&now, &tmv));
      BENCH("gmtime_r", gmtime_r(&now, &tmv));
      BENCH("strftime %c", strftime(tb, sizeof tb, "%c", &tmv));
      BENCH("tzset", tzset());
      BENCH("clock_gettime", clock_gettime(CLOCK_REALTIME, &t0));
      BENCH("getpid", (void)getpid());
      BENCH("malloc+free 4K", free(malloc(4096)));
      {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        volatile uint64_t acc = 0;
        for (uint64_t i = 0; i < 300000000ull; ++i) acc += i ^ (acc >> 3);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        slx_log("bench: 300M-iteration compute loop %.0f ms (main thread)", ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 1e6);
        struct sched_param sp;
        int pol = -1;
        pthread_getschedparam(pthread_self(), &pol, &sp);
        slx_log("bench: main thread policy %d priority %d", pol, sp.sched_priority);
      }
      BENCH("usleep(1000)", usleep(1000));
      BENCH("nanosleep 1 ms", { struct timespec d = {0, 1000000}; nanosleep(&d, 0); });
      BENCH("poll(0 fds, 1 ms)", poll(0, 0, 1));
      {
        int kq = kqueue();
        struct timespec d = {0, 1000000};
        struct kevent ev;
        BENCH("kevent timeout 1 ms", kevent(kq, 0, 0, &ev, 1, &d));
        close(kq);
      }
      {
        static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        static pthread_cond_t c = PTHREAD_COND_INITIALIZER;
        BENCH("cond_timedwait 1 ms (realtime)", {
          struct timespec ab;
          clock_gettime(CLOCK_REALTIME, &ab);
          ab.tv_nsec += 1000000;
          if (ab.tv_nsec >= 1000000000) ab.tv_sec++, ab.tv_nsec -= 1000000000;
          pthread_mutex_lock(&m);
          pthread_cond_timedwait(&c, &m, &ab);
          pthread_mutex_unlock(&m);
        });
      }
      BENCH("sched_yield", sched_yield());
      BENCH("pthread_mutex lock/unlock", { static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; pthread_mutex_lock(&m); pthread_mutex_unlock(&m); });
    }
    slx_log("bench: write() to /dev/null %.3f ms", ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / 50 / 1e6);
  }
  if (getenv("SLX_CRASH_HANDLER")) install_crash_handlers(); /* the PS5 kernel's own report is more accurate */
#else
  install_crash_handlers();
#endif
#ifdef SLX_PS5
  if (g_supervised) wait_for_supervisor();
#endif
  start_guest(argc - 1, argv + 1);
}
