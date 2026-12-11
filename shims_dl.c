// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* slx batch 3: dynamic loading (our fake libpulse/libpipewire), unwinding support,
 * ucontext, and the last plain passthroughs that need no conversion. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shims.h"
#include "slx.h"

/* ------------------------------------------------------------------ dl* */
#define H_PULSE ((void*)0x5e1f0001)
static __thread char t_dlerr[160];
static __thread int t_dlerr_set;
extern void* slx_pulse_symbol(const char* name); /* fake_pulse.c, built into slx */

static void* s_dlopen(const char* name, int flags) {
  (void)flags;
  if (!name) return (void*)-2; /* the main program */
  if (strstr(name, "libpulse.so")) {
    slx_log("dlopen(%s) -> built-in fake libpulse", name);
    return H_PULSE;
  }
  if (slx_verbose) slx_log("dlopen(%s) -> not available", name);
  snprintf(t_dlerr, sizeof t_dlerr, "%s: cannot open shared object file: No such file or directory", name);
  t_dlerr_set = 1;
  return 0;
}
static void* s_dlsym(void* h, const char* name) {
  void* f = 0;
  if (h == H_PULSE) f = slx_pulse_symbol(name);
  else if (h == (void*)-2 || h == 0 || h == (void*)-1) f = slx_find_impl(name); /* self / RTLD_DEFAULT / NEXT */
  if (!f) {
    snprintf(t_dlerr, sizeof t_dlerr, "undefined symbol: %s", name);
    t_dlerr_set = 1;
    return 0;
  }
  return slx_stub_for(name, f); /* the guest must call host code through a stub */
}
static int s_dlclose(void* h) { (void)h; return 0; }
static char* s_dlerror(void) {
  if (!t_dlerr_set) return 0;
  t_dlerr_set = 0;
  return t_dlerr;
}
static int s_dladdr(const void* addr, Dl_info* info) {
  const uint8_t* a = addr;
  if (a < g_img.base || a >= g_img.base + g_img.span) return 0;
  memset(info, 0, sizeof *info);
  info->dli_fname = g_img.path;
  info->dli_fbase = g_img.base;
  return 1;
}
struct linux_dl_phdr_info {
  uint64_t dlpi_addr;
  const char* dlpi_name;
  const Elf64_Phdr* dlpi_phdr;
  uint16_t dlpi_phnum;
  unsigned long long dlpi_adds, dlpi_subs;
  size_t dlpi_tls_modid;
  void* dlpi_tls_data;
};
static int s_dl_iterate_phdr(void* cb, void* data) {
  struct linux_dl_phdr_info i;
  memset(&i, 0, sizeof i);
  i.dlpi_addr = (uint64_t)(uintptr_t)g_img.base;
  i.dlpi_name = "";
  i.dlpi_phdr = g_img.phdr;
  i.dlpi_phnum = g_img.ehdr->e_phnum;
  i.dlpi_adds = i.dlpi_subs = 1;
  i.dlpi_tls_modid = 1;
  return (int)slx_call_guest(cb, slx_cur(), (uint64_t)(uintptr_t)&i, sizeof i, (uint64_t)(uintptr_t)data, 0);
}

/* ------------------------------------------------------------------ ucontext (raw: no %fs switch) */
extern int slx_getcontext(void* ucp);
extern int slx_swapcontext(void* save, const void* load);
extern void slx_ctx_exit(void);
/* makecontext(ucp, fn, argc, ...): runs on the guest side; touches no host TLS */
static void slx_makecontext(void* ucp, void (*fn)(void), int argc, ...) {
  uint8_t* u = ucp;
  void* link = *(void**)(u + 8);
  void* sp = *(void**)(u + 16);
  const size_t size = *(size_t*)(u + 32);
  uint64_t* top = (uint64_t*)(((uintptr_t)sp + size) & ~0xfull);
  *--top = 0;                                 /* alignment slot */
  *--top = (uint64_t)(uintptr_t)slx_ctx_exit; /* fn's return address */
  *(uint64_t*)(u + 40) = (uint64_t)(uintptr_t)link; /* rbx: for slx_ctx_exit */
  *(uint64_t*)(u + 88) = (uint64_t)(uintptr_t)top;  /* rsp */
  *(uint64_t*)(u + 96) = (uint64_t)(uintptr_t)fn;   /* rip */
  va_list ap;
  va_start(ap, argc);
  for (int i = 0; i < argc && i < 6; ++i) *(uint64_t*)(u + 104 + 8 * i) = va_arg(ap, uint64_t);
  va_end(ap);
}
/* Pure functions: no thread-local state, no errno, no locale, no callbacks. They run
 * directly with the guest's %fs, skipping the two sysarch calls a stub costs (about
 * 2.7 us on the PS5, which adds up fast: these are most of Soloist's calls). */
#include <math.h>
#include <string.h>
#include <wchar.h>
#define R(name) {#name, (void*)name}
static void* raw_memcpy_chk(void* d, const void* s, size_t n, size_t dl) { (void)dl; return memcpy(d, s, n); }
static void* raw_memset_chk(void* d, int c, size_t n, size_t dl) { (void)dl; return memset(d, c, n); }
const slx_shim slx_raw_imports[] = {
    R(memcpy), R(memmove), R(memset), R(memcmp), R(bcmp), R(memchr), R(memrchr), R(strlen), R(strnlen), R(strcmp),
    R(strncmp), R(strchr), R(strrchr), R(strstr), R(strcpy), R(strncpy), R(strcat), R(strncat), R(strspn), R(strcspn),
    R(strpbrk), R(stpcpy), R(wmemcpy), R(wmemset), R(wmemmove), R(wmemcmp), R(wmemchr), R(wcslen), R(wcscmp), R(wcsncmp),
    {"__memcpy_chk", (void*)raw_memcpy_chk}, {"__memset_chk", (void*)raw_memset_chk},
    R(ceil), R(ceilf), R(floor), R(floorf), R(round), R(roundf), R(trunc), R(truncf), R(fabs), R(fabsf), R(sqrt), R(sqrtf),
    R(fmin), R(fminf), R(fmax), R(fmaxf), R(copysign), R(copysignf), R(lround), R(lroundf), R(llround), R(llroundf),
    R(rint), R(rintf), R(lrint), R(lrintf), R(nearbyint), R(sin), R(cos), R(tan), R(sinf), R(cosf), R(tanf), R(atan),
    R(atan2), R(atan2f), R(exp), R(expf), R(exp2), R(log), R(logf), R(log2), R(log10), R(log10f), R(pow), R(powf),
    R(fmod), R(fmodf), R(modf), R(frexp), R(ldexp), R(hypot), R(cbrt),
    {"getcontext", (void*)slx_getcontext},
    {"swapcontext", (void*)slx_swapcontext},
    {"makecontext", (void*)slx_makecontext},
};
const size_t slx_raw_imports_count = sizeof slx_raw_imports / sizeof slx_raw_imports[0];

/* ------------------------------------------------------------------ table */
#define S(name) {#name, (void*)s_##name}
const slx_shim slx_shims_dl[] = {
    S(dlopen), S(dlsym), S(dlclose), S(dlerror), S(dladdr), S(dl_iterate_phdr),
};
const size_t slx_shims_dl_count = sizeof slx_shims_dl / sizeof slx_shims_dl[0];
