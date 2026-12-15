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
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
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

#include "crash_ctx.h"
#include "slx.h"
#include "trace_session.h"
#ifdef SLX_PS5
#include "platform/ps5_dns.h"
#endif
#include "shadow_sync.h"
#include "shims.h"

#ifndef SLX_VERSION
#define SLX_VERSION "v1.0.6-beta.5"
#endif

/* ------------------------------------------------------------------ logging */
int slx_verbose;
int slx_shadow_sync_enabled = 1; /* shadow_sync.h: on by default, opt out via SLX_SHADOW_SYNC=0 */
volatile int slx_fs_switch_err; /* tramp.S stores a failed sysarch errno here */
/* Guarded against inter-line interleaving: without this, fprintf+vfprintf+fputc
 * races other threads' triplets, mangling the log (seen in shadow_sync tests). */
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
void slx_log(const char* fmt, ...) {
  const int fe = slx_fs_switch_err;
  va_list ap;
  va_start(ap, fmt);
  pthread_mutex_lock(&g_log_mu);
  if (fe) { /* emitted once, at the next regular log call after the failure */
    static int reported;
    if (fe != reported) { reported = fe; fprintf(stderr, "[slx] fs-switch err=%d\n", fe); }
  }
  fprintf(stderr, "[slx] ");
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  pthread_mutex_unlock(&g_log_mu);
  va_end(ap);
}

/* ------------------------------------------------------------------ guest image */
slx_image g_img;

uintptr_t slx_guest_base(void) { return (uintptr_t)g_img.base; }
size_t slx_guest_size(void) { return (size_t)g_img.span; }

/* ----------------------------------------------- host module map (diagnostic)
 * Cached at startup for crash-handler rip->module lookups. dl_iterate_phdr is
 * not signal-safe to call directly (rtld lock), so we walk it once at init
 * and read the snapshot from the signal handler. */
#define SLX_MODMAP_MAX 192
typedef struct { uintptr_t base, end; char name[96]; } slx_module;
static slx_module g_modules[SLX_MODMAP_MAX];
static unsigned g_nmodules;
#ifdef SLX_PS5
#include <ps5/kernel.h>
#include <sys/sysctl.h>
#include <sys/user.h>
/* Host module map for crash rip->module lookups, from two sources:
 *  - a known-name dynlib probe (kernel_dynlib_handle + kernel_dynlib_mapbase_addr
 *    via <ps5/kernel.h>, -lkernel already linked): gives a name+base where the
 *    VMMAP path is hidden (beta.3 saw every kve_path empty on FW 4.03 and 9.40).
 *    We have no size, so a probe gets a 16 MiB window only (base+0x1000000; note
 *    base+0x10000000 would be 256 MiB) as a conservative crash-lookup region.
 *  - raw KERN_PROC_VMMAP entries (see tools/radio-probe/probe.cpp vmwhere):
 *    logged verbatim (paths included, empty or not) to show the raw landscape,
 *    and coalesced by consecutive same path for named modules; anonymous
 *    entries stay separate.
 * dl_iterate_phdr builds on PS5 but isn't linked in -lkernel.
 * module_lookup scans all entries and picks the nearest preceding base
 * among named entries (probe windows overlap), falling back to the
 * nearest preceding anonymous entry only if no named entry matches. */
#define SLX_VMMAP_LOG_MAX 128
static void module_store(uintptr_t base, uintptr_t end, const char* name) {
  if (g_nmodules >= SLX_MODMAP_MAX || !base || end <= base) return;
  slx_module* m = &g_modules[g_nmodules++];
  m->base = base;
  m->end = end;
  const char* slash = strrchr(name, '/');
  if (slash) name = slash + 1;
  size_t k = 0;
  while (name[k] && k < sizeof m->name - 1) { m->name[k] = name[k]; ++k; }
  m->name[k] = 0;
}
static void log_module_map(void) {
  g_nmodules = 0;
  /* 1. Known-name dynlib probe. */
  static const char* const kDynlibNames[] = {
      "libkernel.sprx", "libkernel_sys.sprx", "libkernel_web.sprx",
      "libSceLibcInternal.sprx", "libSceLibcMw.sprx", "libc.so.1", "libpthread.so.0",
      "libm.so.5", "libSceNet.sprx", "libSceNetCtl.sprx", "libSceSysmodule.sprx",
      "libSceSystemService.sprx", "libSceUserService.sprx",
  };
  slx_module probes[sizeof kDynlibNames / sizeof kDynlibNames[0]];
  unsigned nprobes = 0;
  for (size_t i = 0; i < sizeof kDynlibNames / sizeof kDynlibNames[0]; ++i) {
    const char* name = kDynlibNames[i];
    uint32_t h = 0;
    if (kernel_dynlib_handle(getpid(), name, &h)) {
      if (slx_verbose) slx_log("  dynlib: %s not found", name);
      continue;
    }
    const uintptr_t base = (uintptr_t)kernel_dynlib_mapbase_addr(getpid(), h);
    if (!base) {
      if (slx_verbose) slx_log("  dynlib: %s no mapbase", name);
      continue;
    }
    /* Probe-window only (see header comment): real sizes are unknown. */
    probes[nprobes].base = base;
    probes[nprobes].end = base + 0x1000000; /* 16 MiB window */
    size_t k = 0; /* stored name with the .sprx extension stripped for brevity */
    while (name[k] && k < sizeof probes[nprobes].name - 1) { probes[nprobes].name[k] = name[k]; ++k; }
    probes[nprobes].name[k] = 0;
    const size_t len = strlen(probes[nprobes].name);
    if (len > 5 && !strcmp(probes[nprobes].name + len - 5, ".sprx")) probes[nprobes].name[len - 5] = 0;
    ++nprobes;
    slx_log("  dynlib: %s base=0x%lx", name, (unsigned long)base);
  }
  /* 2. Raw VMMAP entries: named coalesced into g_modules now, anonymous deferred. */
  uintptr_t anon_base[SLX_VMMAP_LOG_MAX], anon_end[SLX_VMMAP_LOG_MAX];
  unsigned nanon = 0, nvmmap = 0;
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, getpid()};
  size_t sz = 0;
  if (sysctl(mib, 4, 0, &sz, 0, 0) || !sz) {
    slx_log("module map: vmmap size failed (errno %d)", errno);
  } else {
    sz += sz / 4;
    uint8_t* mb = (uint8_t*)malloc(sz);
    if (!mb) {
      slx_log("module map: oom");
    } else if (sysctl(mib, 4, mb, &sz, 0, 0)) {
      slx_log("module map: vmmap read failed (errno %d)", errno);
      free(mb);
    } else {
      const char* cur_path = 0;
      uintptr_t cur_base = 0, cur_end = 0;
      for (size_t o = 0; o + sizeof(struct kinfo_vmentry) <= sz;) {
        const struct kinfo_vmentry* e = (const struct kinfo_vmentry*)(mb + o);
        if (e->kve_structsize <= 0) break;
        o += (size_t)e->kve_structsize;
        if (nvmmap < SLX_VMMAP_LOG_MAX) { /* kve_protection: VM_PROT bits 1=r 2=w 4=x */
          const int p = e->kve_protection;
          slx_log("  vmmap[%u] base=0x%lx size=0x%lx prot=%c%c%c off=0x%lx [%s]", nvmmap,
                  (unsigned long)e->kve_start, (unsigned long)(e->kve_end - e->kve_start),
                  p & 1 ? 'r' : '-', p & 2 ? 'w' : '-', p & 4 ? 'x' : '-',
                  (unsigned long)e->kve_offset, e->kve_path);
        }
        ++nvmmap;
        if (!e->kve_path[0]) { /* anonymous mapping: stays its own entry, after the probes */
          if (cur_path) { module_store(cur_base, cur_end, cur_path); cur_path = 0; }
          if (nanon < SLX_VMMAP_LOG_MAX) {
            anon_base[nanon] = e->kve_start;
            anon_end[nanon] = e->kve_end;
            ++nanon;
          }
          continue;
        }
        if (cur_path && !strcmp(cur_path, e->kve_path) && e->kve_start == cur_end) {
          cur_end = e->kve_end;
          continue;
        }
        if (cur_path) module_store(cur_base, cur_end, cur_path);
        cur_path = e->kve_path;
        cur_base = e->kve_start;
        cur_end = e->kve_end;
      }
      if (cur_path) module_store(cur_base, cur_end, cur_path);
      free(mb);
    }
  }
  for (unsigned i = 0; i < nprobes; ++i) module_store(probes[i].base, probes[i].end, probes[i].name);
  for (unsigned i = 0; i < nanon; ++i) module_store(anon_base[i], anon_end[i], "[anon]");
  slx_log("module map: %u loaded (%u dynlib probes, %u vmmap entries)", g_nmodules, nprobes, nvmmap);
  for (unsigned i = 0; i < g_nmodules; ++i) {
    slx_log("  module[%u] %s base=0x%lx size=0x%lx", i, g_modules[i].name,
            (unsigned long)g_modules[i].base,
            (unsigned long)(g_modules[i].end - g_modules[i].base));
  }
}
/* Signal-safe: linear scan of snapshot. Probes use overlapping 16 MiB
 * windows, so a first hit can name the wrong module: pick the smallest
 * addr - base among matching non-[anon] entries, and use [anon] only if
 * no named entry matches. Returns 1 and fills out on hit. */
static int module_lookup(uintptr_t addr, const char** out_name, uintptr_t* out_off) {
  const slx_module* best = 0;
  const slx_module* best_anon = 0;
  uintptr_t best_off = 0, best_anon_off = 0;
  for (unsigned i = 0; i < g_nmodules; ++i) {
    const slx_module* m = &g_modules[i];
    if (addr < m->base || addr >= m->end) continue;
    const uintptr_t off = addr - m->base;
    if (slx_streq(m->name, "[anon]")) {
      if (!best_anon || off < best_anon_off) { best_anon = m; best_anon_off = off; }
    } else if (!best || off < best_off) {
      best = m; best_off = off;
    }
  }
  if (!best) { best = best_anon; best_off = best_anon_off; }
  if (!best) return 0;
  *out_name = best->name;
  *out_off = best_off;
  return 1;
}
#else
static void log_module_map(void) {}
static int module_lookup(uintptr_t a, const char** n, uintptr_t* o) { (void)a; (void)n; (void)o; return 0; }
#endif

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
    if (slx_streq(slx_import_name[i], name)) return i;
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
#ifdef SLX_PS5
  /* Split first (see protect_segments): a PROT_EXEC mprotect alone would flip
   * the whole stub mapping's vm_map_entry to R-X without splitting it. */
  if (mprotect(g_stubs, sz, PROT_READ)) die("split stubs");
#endif
  if (mprotect(g_stubs, sz, PROT_READ | PROT_EXEC)) die("protect stubs");
}

void* slx_find_raw(const char* name) {
  if (!name) return 0;
  for (size_t i = 0; i < slx_raw_imports_count; ++i)
    if (slx_streq(slx_raw_imports[i].name, name)) return slx_raw_imports[i].fn;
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
   * end up RWX; pure code pages are RX; everything else stays RW.
   * Why the PROT_READ mprotect before each PROT_EXEC one below: in
   * ps5-payload-sdk, mprotect() with PROT_EXEC routes to
   * kernel_set_vmem_protection(), which writes vm_map_entry->protection
   * directly WITHOUT splitting the vm_map_entry. Without splitting first, a
   * single mmap'd guest span with 0 shared RWX pages has its entire 34 MB
   * vm_map_entry (including .data and .bss) turned R-X (non-writable).
   * Calling mprotect(addr, len, PROT_READ) first (without PROT_EXEC) invokes
   * real SYS_mprotect, which splits the vm_map_entry cleanly at
   * [addr, addr+len) before PROT_EXEC is applied to only that isolated
   * entry. */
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
      if (mprotect(g_img.base + q * pg, (e - q) * pg, PROT_READ)) die("split pages");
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

/* PS5-only startup diagnostic for the guest's last writable (BSS) pages:
 * logs the guest vmmap and probes the control/tail pages of the last
 * writable non-exec PT_LOAD. It never repairs protections: a non-writable
 * tail page is logged as a warning so a broken vm_map_entry split stays
 * visible instead of being masked by a recovery mprotect. Each probe step
 * is logged before the access (and slx_log flushes) so a fault still names
 * the step that faulted. */
#ifdef SLX_PS5
static void check_guest_bss_pages(void) {
  const uintptr_t base = (uintptr_t)g_img.base;
  const uintptr_t span = (uintptr_t)g_img.span;
  const uintptr_t end = base + span;
  slx_log("guest map: base=0x%lx span=0x%lx end=0x%lx stubs=0x%lx", (unsigned long)base,
          (unsigned long)span, (unsigned long)end, (unsigned long)(uintptr_t)g_stubs);
  { /* vmmap entries overlapping [base, base + span + 0x10000) */
    const uintptr_t vmmap_end = end + 0x10000;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, getpid()};
    size_t sz = 0;
    if (sysctl(mib, 4, 0, &sz, 0, 0) || !sz) {
      slx_log("guest map: vmmap size failed (errno %d)", errno);
    } else {
      sz += sz / 4;
      uint8_t* mb = (uint8_t*)malloc(sz);
      if (!mb) {
        slx_log("guest map: vmmap oom");
      } else if (sysctl(mib, 4, mb, &sz, 0, 0)) {
        slx_log("guest map: vmmap read failed (errno %d)", errno);
        free(mb);
      } else {
        unsigned idx = 0;
        for (size_t o = 0; o + sizeof(struct kinfo_vmentry) <= sz;) {
          const struct kinfo_vmentry* e = (const struct kinfo_vmentry*)(mb + o);
          if (e->kve_structsize <= 0) break;
          o += (size_t)e->kve_structsize;
          if (e->kve_start < vmmap_end && e->kve_end > base) {
            const int prot = e->kve_protection; /* VM_PROT bits 1=r 2=w 4=x */
            char protstr[4] = {prot & 1 ? 'r' : '-', prot & 2 ? 'w' : '-', prot & 4 ? 'x' : '-', 0};
            slx_log("  guest-vmmap[%u] base=0x%lx size=0x%lx prot=%s", idx,
                    (unsigned long)e->kve_start, (unsigned long)(e->kve_end - e->kve_start), protstr);
            ++idx;
          }
        }
        free(mb);
      }
    }
  }
  const Elf64_Phdr* p = 0; /* writable non-exec PT_LOAD with room for a word, highest end wins */
  uint64_t best_end = 0;
  for (int i = 0; i < g_img.ehdr->e_phnum; ++i) {
    const Elf64_Phdr* cand = &g_img.phdr[i];
    if (cand->p_type != PT_LOAD || !(cand->p_flags & PF_W) || (cand->p_flags & PF_X) || cand->p_memsz < 8)
      continue;
    if (!(cand->p_vaddr <= UINT64_MAX - cand->p_memsz)) continue;
    const uint64_t cand_end = cand->p_vaddr + cand->p_memsz;
    if (!p || cand_end > best_end) {
      p = cand;
      best_end = cand_end;
    }
  }
  if (!p) {
    slx_log("guest bss pages: no writable non-exec PT_LOAD segment with memsz >= 8");
    return;
  }
  const uint64_t tail_end = p->p_vaddr + p->p_memsz;
  const uint64_t tail_page = (tail_end - 1) & ~0x3fffull;
  uint64_t ctrl_page = (p->p_vaddr + 0x3fff) & ~0x3fffull;
  if (ctrl_page >= tail_page) ctrl_page = p->p_vaddr & ~0x3fffull;
  const int tail_in_span = tail_page < g_img.span;
  int tail_exec_overlap = 0; /* same 16 KiB page test as protect_segments */
  for (int i = 0; i < g_img.ehdr->e_phnum; ++i) {
    const Elf64_Phdr* x = &g_img.phdr[i];
    if (x->p_type != PT_LOAD || !(x->p_flags & PF_X) || !x->p_memsz) continue;
    const uint64_t first_page = x->p_vaddr & ~0x3fffull;
    const uint64_t last_page = (x->p_vaddr + x->p_memsz - 1) & ~0x3fffull;
    if (tail_page >= first_page && tail_page <= last_page) tail_exec_overlap = 1;
  }
  slx_log("guest bss pages: seg vaddr=0x%lx memsz=0x%lx tail_end=0x%lx tail_page=0x%lx ctrl_page=0x%lx in_span=%d exec_overlap=%d",
          (unsigned long)p->p_vaddr, (unsigned long)p->p_memsz, (unsigned long)tail_end,
          (unsigned long)tail_page, (unsigned long)ctrl_page, tail_in_span, tail_exec_overlap);
  int ctrl_prot = kernel_get_vmem_protection(getpid(), (intptr_t)((uint64_t)base + ctrl_page), 0x4000);
  int tail_prot = kernel_get_vmem_protection(getpid(), (intptr_t)((uint64_t)base + tail_page), 0x4000);
  const int stubs_prot = kernel_get_vmem_protection(getpid(), (intptr_t)(uintptr_t)g_stubs, 0x4000);
  slx_log("guest bss pages: prot ctrl=0x%lx:%d tail=0x%lx:%d stubs=0x%lx:%d", (unsigned long)(base + ctrl_page),
          ctrl_prot, (unsigned long)(base + tail_page), tail_prot, (unsigned long)(uintptr_t)g_stubs, stubs_prot);
  if (tail_in_span && !tail_exec_overlap && tail_prot >= 0 && !(tail_prot & PROT_WRITE)) {
    slx_log("guest bss pages: WARNING tail page 0x%lx is not writable (prot=%d): "
            "vm_map_entry split is broken, BSS writes to this page will fault",
            (unsigned long)(base + tail_page), tail_prot);
  }
  if (ctrl_page >= p->p_vaddr && ctrl_page < g_img.span && ctrl_page + 4 <= tail_end && ctrl_page != tail_page) {
    if (!(ctrl_prot > 0 && (ctrl_prot & PROT_READ))) {
      slx_log("guest bss pages: skipping ctrl read/write (ctrl prot=%d)", ctrl_prot);
    } else {
      volatile uint32_t* ctrl_ptr = (volatile uint32_t*)(g_img.base + ctrl_page);
      slx_log("guest bss pages: reading ctrl word at 0x%lx", (unsigned long)(base + ctrl_page));
      const uint32_t v = *ctrl_ptr;
      slx_log("guest bss pages: ctrl word at 0x%lx = 0x%x", (unsigned long)(base + ctrl_page), (unsigned)v);
      if (ctrl_prot > 0 && (ctrl_prot & PROT_WRITE)) {
        slx_log("guest bss pages: writing ctrl word at 0x%lx back", (unsigned long)(base + ctrl_page));
        *ctrl_ptr = v;
        slx_log("guest bss pages: ctrl word write ok");
      } else {
        slx_log("guest bss pages: skipping ctrl write (ctrl prot=%d)", ctrl_prot);
      }
    }
  } else {
    slx_log("guest bss pages: skipping ctrl probe (ctrl_page=0x%lx vaddr=0x%lx tail_page=0x%lx tail_end=0x%lx)",
            (unsigned long)ctrl_page, (unsigned long)p->p_vaddr, (unsigned long)tail_page,
            (unsigned long)tail_end);
  }
  {
    uintptr_t tail_off = (tail_end - 8) & ~7ull;
    if (tail_in_span && tail_off >= p->p_vaddr && tail_off >= tail_page && tail_off + 4 <= tail_end) {
      if (!(tail_prot > 0 && (tail_prot & PROT_READ))) {
        slx_log("guest bss pages: skipping tail read/write (tail prot=%d)", tail_prot);
      } else {
        volatile uint32_t* tail_ptr = (volatile uint32_t*)(g_img.base + tail_off);
        slx_log("guest bss pages: reading tail BSS word at 0x%lx", (unsigned long)(base + tail_off));
        const uint32_t v = *tail_ptr;
        slx_log("guest bss pages: tail BSS word at 0x%lx = 0x%x", (unsigned long)(base + tail_off), (unsigned)v);
        if (tail_prot > 0 && (tail_prot & PROT_WRITE)) {
          slx_log("guest bss pages: writing tail BSS word at 0x%lx back", (unsigned long)(base + tail_off));
          *tail_ptr = v;
          slx_log("guest bss pages: tail BSS word write ok");
        } else {
          slx_log("guest bss pages: skipping tail write because tail page is non-writable (prot=%d)",
                  tail_prot);
        }
      }
    } else {
      slx_log("guest bss pages: skipping tail probe (tail_off=0x%lx tail_page=0x%lx tail_end=0x%lx)",
              (unsigned long)tail_off, (unsigned long)tail_page, (unsigned long)tail_end);
    }
  }
}
#else
static void check_guest_bss_pages(void) {}
#endif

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
  trace_session_retire(t->trace);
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
  t->trace = trace_session_register();
  t_cur = t;
  for (int i = 0; i < MAX_TCBS; ++i) {
    slx_tcb* z = 0;
    if (__atomic_compare_exchange_n(&g_tcbs[i], &z, t, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) break;
  }
  return t;
}

int slx_trace_to(const char* path) {
  int saved = errno;
  int error = trace_session_open(path);
  if (!error && path && t_cur && !t_cur->trace) {
    t_cur->trace = trace_session_register();
    error = trace_session_names(slx_import_name, (unsigned)g_nimports);
  }
  if (error) slx_log("trace configuration failed (errno %d)", error);
  errno = saved;
  return error;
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
      if (sy[k].st_shndx != SHN_UNDEF && slx_streq(str + sy[k].st_name, name)) return g_img.base + sy[k].st_value;
  }
  return 0;
}

/* ------------------------------------------------------------------ crash report */
static slx_tcb* g_crash_tcb; /* set by crash_handler: the guest TCB that was active, if any */
static char* cr_str(char* p, const char* s) { while (*s) *p++ = *s++; return p; }
static char* cr_hex(char* p, uint64_t v) {
  for (int i = 15; i >= 0; --i) { unsigned d = (v >> (i * 4)) & 0xf; *p++ = (char)(d < 10 ? '0' + d : 'a' + (d - 10)); }
  return p;
}
static char* cr_hex_trim(char* p, uint64_t v) {
  char tmp[16]; int n = 0;
  do { unsigned d = (unsigned)(v & 0xf); tmp[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; } while (v);
  while (n) *p++ = tmp[--n];
  return p;
}
static char* cr_dec(char* p, int v) {
  if (v < 0) { *p++ = '-'; v = -v; }
  char tmp[11]; int n = 0;
  do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
  while (n) *p++ = tmp[--n];
  return p;
}
void slx_crash_report(int sig, siginfo_t* si, void* ucv) {
  /* Signal-safe: bounded in-memory trace to its reserved fd first, then ONE
   * raw-write summary line to stderr (slx.log), then unlink + _exit. We do not
   * use fprintf/snprintf/dladdr or walk the faulting stack: the previous
   * stdio-based report hung mid-call on PS5 when the kernel delivers sig=0
   * (seen live 2026-12-13 and in issue #1 reporter logs), after which the
   * faulting instruction re-executed forever and the console needed a reboot.
   * The register values come from slx_decode_ucontext (crash_ctx.h): on PS5
   * the SDK mc_* offsets are wrong by 48 bytes (the kernel uc_mcontext starts
   * at byte 64 of the ucontext_t, not 16), so the PS5 path reads the verified
   * live offsets byte by byte. The nested-call history, caller RAs and errno
   * are already in trace.txt from trace_session_crash. */
  (void)trace_session_crash(sig, si ? (uintptr_t)si->si_addr : 0, (uintptr_t)ucv);
  slx_crash_regs regs;
  (void)slx_decode_ucontext(ucv, &regs);
  char buf[384], *p = buf;
  p = cr_str(p, "[slx] CRASH sig=");
  p = cr_dec(p, sig);
  p = cr_str(p, " addr=0x");
  p = cr_hex(p, si ? (uint64_t)(uintptr_t)si->si_addr : 0);
  p = cr_str(p, " rip=0x");
  p = cr_hex(p, regs.rip);
  p = cr_str(p, " rsp=0x");
  p = cr_hex(p, regs.rsp);
  p = cr_str(p, " rax=0x");
  p = cr_hex(p, regs.rax);
  p = cr_str(p, " rbx=0x");
  p = cr_hex(p, regs.rbx);
  p = cr_str(p, " rcx=0x");
  p = cr_hex(p, regs.rcx);
  p = cr_str(p, " rdx=0x");
  p = cr_hex(p, regs.rdx);
  p = cr_str(p, " rdi=0x");
  p = cr_hex(p, regs.rdi);
  p = cr_str(p, " rsi=0x");
  p = cr_hex(p, regs.rsi);
  p = cr_str(p, " fs=");
  p = cr_str(p, g_crash_tcb ? "guest\n" : "host\n");
  (void)!write(STDERR_FILENO, buf, (size_t)(p - buf));
  { /* fault context the main line has no room for: mc addr/trapno/err + side depth */
    char ebuf[256], *e = ebuf;
    e = cr_str(e, "  ctx: mc_addr=0x");
    e = cr_hex(e, regs.mc_addr);
    e = cr_str(e, " trapno=0x");
    e = cr_hex_trim(e, regs.trapno);
    e = cr_str(e, " err=0x");
    e = cr_hex_trim(e, regs.err);
    e = cr_str(e, " depth=");
    if (g_crash_tcb) {
      e = cr_str(e, "0x");
      e = cr_hex_trim(e, (uint64_t)g_crash_tcb->depth);
    } else {
      e = cr_str(e, "n/a");
    }
    *e++ = '\n';
    (void)!write(STDERR_FILENO, ebuf, (size_t)(e - ebuf));
  }
  { /* module lookup for rip: tells us which host .sprx owns the fault site. */
    const uintptr_t rip = (uintptr_t)regs.rip;
    const char* name = 0; uintptr_t off = 0;
    if (rip && module_lookup(rip, &name, &off)) {
      char mbuf[256], *q = mbuf;
      q = cr_str(q, "  rip in ");
      while (*name && q < mbuf + sizeof mbuf - 32) *q++ = *name++;
      q = cr_str(q, "+0x");
      q = cr_hex_trim(q, off);
      *q++ = '\n';
      (void)!write(STDERR_FILENO, mbuf, (size_t)(q - mbuf));
    } else {
      const uintptr_t gb = slx_guest_base();
      const size_t gs = slx_guest_size();
      if (gs && rip >= gb && rip - gb < gs) {
        char mbuf[256], *q = mbuf;
        q = cr_str(q, "  rip in soloist+0x");
        q = cr_hex_trim(q, rip - gb);
        *q++ = '\n';
        (void)!write(STDERR_FILENO, mbuf, (size_t)(q - mbuf));
      }
    }
  }
  if (g_crash_tcb) {
    /* Up to 4 innermost side-stack entries: import + host impl + guest RA.
     * Plain loads/writes only (signal-safe, no stdio); names are the stable
     * relocation-time strings. */
    trace_thread* tt = g_crash_tcb->trace ? g_crash_tcb->trace : trace_session_active();
    const uint64_t depth = g_crash_tcb->depth;
    const uintptr_t gb = slx_guest_base();
    const size_t gs = slx_guest_size();
    unsigned shown = 0;
    for (uint64_t k = depth; k > 0 && shown < 4; --k, ++shown) {
      if (k > SLX_SIDE_STACK) break;
      const unsigned slot = (unsigned)(k - 1);
      const uint64_t imp = tt ? trace_session_active_import(tt, slot) : UINT64_MAX;
      const char* name = imp < (uint64_t)SLX_MAX_IMPORTS && slx_import_name[imp] ? slx_import_name[imp] : "?";
      const uint64_t host = imp < (uint64_t)SLX_MAX_IMPORTS ? (uint64_t)(uintptr_t)slx_impl[imp] : 0;
      const uint64_t ra = g_crash_tcb->side[slot];
      char sbuf[512], *q = sbuf;
      q = cr_str(q, "  side[");
      q = cr_dec(q, (int)slot);
      q = cr_str(q, "] import=");
      while (*name && q < sbuf + sizeof sbuf - 96) *q++ = *name++;
      q = cr_str(q, " host=0x");
      q = cr_hex(q, host);
      q = cr_str(q, " guest_RA=0x");
      q = cr_hex(q, ra);
      if (gs && ra >= gb && ra - gb < gs) {
        q = cr_str(q, " (soloist+0x");
        q = cr_hex_trim(q, ra - gb);
        q = cr_str(q, ")");
      }
      *q++ = '\n';
      (void)!write(STDERR_FILENO, sbuf, (size_t)(q - sbuf));
    }
  }
  /* Leave slx.pid in place: the watchdog restarts us only when pidfile
   * outlives the process (crash). Unlinking here looks like a clean quit. */
  _exit(128 + (sig > 0 ? sig : 11 /* SIGSEGV */));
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
  (void)trace_session_dump();
#ifdef SLX_PS5
  unlink("/data/soloist/slx.pid"); /* a watchdog restarts us only if this outlives the process */
  unlink("/data/soloist/heartbeat");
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
    if (slx_streq(k, "exe")) av[1] = v, ac = ac < 2 ? 2 : ac;
    else if (slx_streq(k, "arg")) { if (ac < 2) ac = 2; av[ac++] = v; }
    else if (slx_streq(k, "env")) { char* e = strchr(v, '='); if (e) { *e = 0; setenv(v, e + 1, 1); } }
    else if (slx_streq(k, "stdin")) { int fd = open(v, O_RDONLY); if (fd >= 0) dup2(fd, 0), close(fd); }
    else if (slx_streq(k, "log")) { int fd = open(v, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd >= 0) dup2(fd, 1), dup2(fd, 2), close(fd); }
    else if (slx_streq(k, "supervised")) g_supervised = atoi(v);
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
    if (slx_streq(in[i], "--data-dir") || slx_streq(in[i], "-D")) dataDir = in[i + 1];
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
/* Progress-gated heartbeat: sr-launch SIGKILLs+restarts us if this file goes stale (>30 s).
 * Written only when slx_hb_tick advanced since the last beat. The counter is bumped by
 * slx_pre_call (every guest->host transition) so a wedged guest stops it; the watcher
 * never bumps its own counter (would self-certify liveness). */
static void heartbeat_write(void) {
  /* Sentinel so the very first call writes even before the guest has made a syscall: launcher
   * sees the file exist, then our counter idle -> stale after 30 s (matches heartbeat.cpp). */
  static uint64_t last_tick = (uint64_t)-1;
  static time_t last_warn;
  const uint64_t now_tick = atomic_load_explicit(&slx_hb_tick, memory_order_relaxed);
  if (now_tick == last_tick) return; /* no guest progress -> stale file -> launcher restarts us */
  int saved_errno = 0;
  int fd = open(SLX_DIR "/heartbeat.tmp", O_WRONLY | O_CREAT | O_NOFOLLOW | O_TRUNC, 0644);
  if (fd < 0) { saved_errno = errno; goto warn; }
  if (write(fd, "ok\n", 3) != 3) { saved_errno = errno ? errno : EIO; close(fd); goto warn; }
  if (close(fd) != 0) { saved_errno = errno; goto warn; }
  if (rename(SLX_DIR "/heartbeat.tmp", SLX_DIR "/heartbeat") != 0) { saved_errno = errno; goto warn; }
  last_tick = now_tick;
  return;
warn: {
    unlink(SLX_DIR "/heartbeat.tmp");
    const time_t now = time(0);
    if (now - last_warn >= 60) { last_warn = now; slx_log("heartbeat: write failed (errno %d)", saved_errno); }
  }
}
static void* quit_watcher(void* arg) {
  (void)arg;
  unlink(SLX_DIR "/quit");
  unlink(SLX_DIR "/heartbeat");
  for (;;) {
    heartbeat_write();
    sleep(1);
    if (access(SLX_DIR "/quit", F_OK) == 0) {
      unlink(SLX_DIR "/quit");
      unlink(SLX_DIR "/slx.pid");
      unlink(SLX_DIR "/heartbeat");
      slx_log("quit file seen: stopping");
      (void)trace_session_dump(); /* flush in-memory records on clean exit */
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

/* Env flags are opt-in: only "1"/"true"/"yes" (any case) enable them;
 * unset, empty, "0"/"false"/"no" and anything else leave them off.
 * SLX_SHADOW_SYNC is the exception: unset or empty leaves it on (see main). */
static int env_truthy(const char* v) {
  return v && (!strcasecmp(v, "1") || !strcasecmp(v, "true") || !strcasecmp(v, "yes"));
}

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
  {
    const char* shadow = getenv("SLX_SHADOW_SYNC");
    const int shadow_set = shadow && *shadow;
    slx_shadow_sync_enabled = shadow_set ? env_truthy(shadow) : 1;
    slx_log("shadow sync: %s (%s)", slx_shadow_sync_enabled ? "enabled" : "disabled",
            shadow_set ? "SLX_SHADOW_SYNC" : "default");
  }
  if (getenv("SLX_SLOWCALLS")) slx_slow_ns = (int64_t)(atof(getenv("SLX_SLOWCALLS")) * 1e6);
  if (getenv("SLX_TRACE")) slx_trace_to(getenv("SLX_TRACE"));
#ifdef SLX_PS5
  {
    const char* crash = getenv("SLX_CRASH_HANDLER");
    const char* trace = getenv("SLX_TRACE");
    const int crash_set = crash && *crash;
    const int trace_on = trace && *trace;
    const int crash_on = crash_set ? env_truthy(crash) : (slx_shadow_sync_enabled || trace_on);
    if (!crash_set && crash_on)
      slx_log("crash handler: enabled (%s)",
              slx_shadow_sync_enabled ? "shadow sync default" : "SLX_TRACE");
    if (crash_on) install_crash_handlers();
  }
#else
  install_crash_handlers();
#endif
  slx_log("slx %s", SLX_VERSION);
  /* One-shot startup diagnostic: tells us if GOT entries used by slx_data_symbol
   * (stdio FILE*) and the internal strcmp (now bypassed but kept for the
   * shims.c:204 passthrough) resolve to sane values. A NULL here on a reporter
   * console pinpoints the issue. */
  slx_log("diag: slx@%p strcmp %p stdin %p stdout %p stderr %p",
          (void*)&slx_data_symbol, (void*)&strcmp,
          (void*)&stdin, (void*)&stdout, (void*)&stderr);
  log_module_map();
#ifdef SLX_PS5
  { /* no SLX_DNS (or "auto"): the console's own DNS server */
    const char* d = getenv("SLX_DNS");
    if (!d || !*d || slx_streq(d, "auto")) {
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
  {
    int error = trace_session_names(slx_import_name, (unsigned)g_nimports);
    if (error) slx_log("trace import dictionary failed (errno %d)", error);
  }
  protect_segments();
  check_guest_bss_pages();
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
#endif
#ifdef SLX_PS5
  if (g_supervised) wait_for_supervisor();
#endif
  start_guest(argc - 1, argv + 1);
}
