// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include "slx_limits.h"

#ifndef R_X86_64_JUMP_SLOT
#define R_X86_64_JUMP_SLOT 7 /* FreeBSD spells it R_X86_64_JMP_SLOT */
#endif

#define SLX_MAX_IMPORTS 1024

/* Guest TCB. Offsets must match tramp.S (T_HOSTFS 0x800 ...). */
typedef struct slx_tcb {
  struct slx_tcb* self;      /* 0x000 glibc tcbhead_t.tcb */
  void* dtv;                 /* 0x008 */
  struct slx_tcb* self2;     /* 0x010 tcbhead_t.self */
  uint8_t pad0[0x28 - 0x18];
  uint64_t stack_guard;      /* 0x028 */
  uint64_t pointer_guard;    /* 0x030 */
  uint8_t pad1[0x800 - 0x38];
  uint64_t host_fs;          /* 0x800 */
  uint64_t depth;            /* 0x808 */
  int32_t guest_errno;       /* 0x810 */
  int32_t pad2;
  uint64_t idx;              /* 0x818 */
  uint64_t side[SLX_SIDE_STACK]; /* 0x820 */
  void* block;               /* allocation start (TLS block lies below the TCB) */
  uint64_t call_start_ns;    /* SLX_SLOWCALLS timing */
  struct trace_thread* trace; /* stable process-lifetime diagnostic storage */
} slx_tcb;
_Static_assert(__builtin_offsetof(slx_tcb, host_fs) == 0x800, "tcb layout");
_Static_assert(__builtin_offsetof(slx_tcb, side) == 0x820, "tcb layout");

typedef struct {
  uint8_t* file;
  const char* path;
  size_t file_size;
  uint8_t* base;
  uint64_t span;
  void* entry;
  const Elf64_Ehdr* ehdr;
  const Elf64_Phdr* phdr;
  Elf64_Dyn* dyn;
  const char* strtab;
  const Elf64_Sym* symtab;
  const uint8_t* tls_image;
  uint64_t tls_filesz, tls_memsz, tls_align;
  const Elf64_Phdr* relro;
  Elf64_Phdr relro_copy;
  void* init;
  void** init_array;
  size_t init_count;
  void** fini_array;
  size_t fini_count;
} slx_image;

extern slx_image g_img;
extern int slx_verbose;
extern const uint64_t* slx_auxv;

void slx_log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
slx_tcb* slx_cur(void);
slx_tcb* slx_new_tcb(void);
void slx_free_tcb(slx_tcb* t);
slx_tcb* slx_tcb_from_fsbase(uint64_t fsbase);
void* slx_stub_for(const char* name, void* host_fn);
void* slx_find_raw(const char* name);
void* slx_guest_sym(const char* name);
uintptr_t slx_guest_base(void); /* mapped guest image (g_img.base/span) */
size_t slx_guest_size(void);
extern volatile int slx_fs_switch_err; /* tramp.S: last sysarch errno (0 = none) */
int slx_trace_to(const char* path); /* error number; NULL dumps and stops */
extern int64_t slx_slow_ns;
/* Guest-progress heartbeat counter: slx_pre_call bumps it on every guest->host
 * transition, so the slx.c watcher writes /data/soloist/heartbeat only while
 * the guest is actually making calls. sr-launch SIGKILLs us on a stale file. */
#include <stdatomic.h>
extern _Atomic uint64_t slx_hb_tick;
void slx_pre_call(void);
slx_tcb* slx_post_call(uint64_t value);
const char* slx_self_dir(void); /* directory of the slx executable */
void slx_on_clean_exit(void);   /* the guest exited normally: drop the PID file */
void slx_run_thread_dtors(void);
uint64_t slx_host_fsbase(void);
uint64_t slx_raw_get_fs(void); /* live %fs base via a direct sysarch call */
uint64_t slx_call_guest(void* fn, void* tcb, uint64_t a, uint64_t b, uint64_t c, uint64_t d);
uint64_t slx_call_guest5(void* fn, void* tcb, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e);

/* Local equality check so slx-internal lookups don't go through the host libc
 * strcmp GOT entry. The sign of the difference is never used at the call sites. */
static inline int slx_streq(const char* a, const char* b) {
  while (*a && *a == *b) { ++a; ++b; }
  return (unsigned char)*a == (unsigned char)*b;
}

/* shims.c */
void* slx_find_impl(const char* name);
void* slx_data_symbol(const char* name);
int slx_errno_to_host(int linux_errno);
int slx_errno_to_linux(int host_errno);

#define GUEST_CALL(fn, ...) slx_call_guest((void*)(fn), slx_cur(), ##__VA_ARGS__)
