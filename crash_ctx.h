// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1 /* REG_* indexes in the Linux gregs branch below */
#endif
#include <stdint.h>
#include <ucontext.h>

/* Decoded crash registers, filled from a signal handler ucontext pointer.
 * All functions here are async-signal-safe: plain byte loads and stores only,
 * no library calls and no alignment assumptions. */
typedef struct {
  uint64_t rip, rsp, rax, rbx, rcx, rdx, rdi, rsi;
  uint64_t r8, r9, r10, r11, rbp, mc_addr;
  uint32_t trapno;
  uint64_t err;
  int valid;
} slx_crash_regs;

/* Little-endian u32 from possibly unaligned memory, byte by byte through a
 * volatile unsigned char pointer. Returns 0 for a NULL pointer. */
static inline uint32_t slx_read_u32_le(const void* src) {
  if (!src) return 0;
  const volatile unsigned char* p = (const volatile unsigned char*)src;
  uint32_t v = 0;
  for (int i = 0; i < 4; ++i) v |= (uint32_t)p[i] << (i * 8);
  return v;
}

/* Little-endian u64 from possibly unaligned memory, byte by byte through a
 * volatile unsigned char pointer. Returns 0 for a NULL pointer. */
static inline uint64_t slx_read_u64_le(const void* src) {
  if (!src) return 0;
  const volatile unsigned char* p = (const volatile unsigned char*)src;
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (i * 8);
  return v;
}

static inline void slx_crash_regs_zero(slx_crash_regs* out) {
  volatile unsigned char* p = (volatile unsigned char*)out;
  for (unsigned i = 0; i < sizeof *out; ++i) p[i] = 0;
}

/* PS5 kernel uc_mcontext layout, verified live on the console with a signal
 * context test. The kernel context starts at byte offset 64 of the PS5
 * ucontext_t (uc_mcontext at 0x40), which is 48 bytes past the offset the SDK
 * headers declare (16). Field offsets below are absolute from the start of
 * the ucontext_t passed to the crash handler (mc_trapno at 192, +128 from
 * uc_mcontext, and mc_err at 216, +152). This decoder is always
 * compiled in, on every host, so host tests can exercise it directly.
 * Returns 1 and sets valid=1 on success. Caller must pass a full kernel
 * SA_SIGINFO ucontext_t (at least 256 readable bytes). On NULL ucv or out,
 * zeroes *out (when out is non-NULL) and returns 0. */
static inline int slx_decode_ps5_ucontext(const void* ucv, slx_crash_regs* out) {
  if (!out) return 0;
  slx_crash_regs_zero(out);
  if (!ucv) return 0;
  const unsigned char* b = (const unsigned char*)ucv;
  out->rdi = slx_read_u64_le(b + 72);
  out->rsi = slx_read_u64_le(b + 80);
  out->rdx = slx_read_u64_le(b + 88);
  out->rcx = slx_read_u64_le(b + 96);
  out->r8 = slx_read_u64_le(b + 104);
  out->r9 = slx_read_u64_le(b + 112);
  out->rax = slx_read_u64_le(b + 120);
  out->rbx = slx_read_u64_le(b + 128);
  out->rbp = slx_read_u64_le(b + 136);
  out->r10 = slx_read_u64_le(b + 144);
  out->r11 = slx_read_u64_le(b + 152);
  out->trapno = slx_read_u32_le(b + 192);
  out->mc_addr = slx_read_u64_le(b + 200);
  out->err = slx_read_u64_le(b + 216);
  out->rip = slx_read_u64_le(b + 224);
  out->rsp = slx_read_u64_le(b + 248);
  out->valid = 1;
  return 1;
}

/* Decode using the layout of the host we were built for. Returns 1 and sets
 * valid=1 on success; zeroes *out and returns 0 on NULL input or when the
 * host layout is not one of the known ones. */
static inline int slx_decode_ucontext(const void* ucv, slx_crash_regs* out) {
  if (!out) return 0;
  slx_crash_regs_zero(out);
  if (!ucv) return 0;
#if defined(SLX_PS5)
  return slx_decode_ps5_ucontext(ucv, out);
#elif defined(__FreeBSD__)
  const ucontext_t* uc = (const ucontext_t*)ucv;
  out->rip = (uint64_t)uc->uc_mcontext.mc_rip;
  out->rsp = (uint64_t)uc->uc_mcontext.mc_rsp;
  out->rax = (uint64_t)uc->uc_mcontext.mc_rax;
  out->rbx = (uint64_t)uc->uc_mcontext.mc_rbx;
  out->rcx = (uint64_t)uc->uc_mcontext.mc_rcx;
  out->rdx = (uint64_t)uc->uc_mcontext.mc_rdx;
  out->rdi = (uint64_t)uc->uc_mcontext.mc_rdi;
  out->rsi = (uint64_t)uc->uc_mcontext.mc_rsi;
  out->r8 = (uint64_t)uc->uc_mcontext.mc_r8;
  out->r9 = (uint64_t)uc->uc_mcontext.mc_r9;
  out->r10 = (uint64_t)uc->uc_mcontext.mc_r10;
  out->r11 = (uint64_t)uc->uc_mcontext.mc_r11;
  out->rbp = (uint64_t)uc->uc_mcontext.mc_rbp;
  out->mc_addr = (uint64_t)uc->uc_mcontext.mc_addr;
  out->trapno = (uint32_t)uc->uc_mcontext.mc_trapno;
  out->err = (uint64_t)uc->uc_mcontext.mc_err;
  out->valid = 1;
  return 1;
#elif defined(__linux__)
  const ucontext_t* uc = (const ucontext_t*)ucv;
  out->rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
  out->rsp = (uint64_t)uc->uc_mcontext.gregs[REG_RSP];
  out->rax = (uint64_t)uc->uc_mcontext.gregs[REG_RAX];
  out->rbx = (uint64_t)uc->uc_mcontext.gregs[REG_RBX];
  out->rcx = (uint64_t)uc->uc_mcontext.gregs[REG_RCX];
  out->rdx = (uint64_t)uc->uc_mcontext.gregs[REG_RDX];
  out->rdi = (uint64_t)uc->uc_mcontext.gregs[REG_RDI];
  out->rsi = (uint64_t)uc->uc_mcontext.gregs[REG_RSI];
  out->r8 = (uint64_t)uc->uc_mcontext.gregs[REG_R8];
  out->r9 = (uint64_t)uc->uc_mcontext.gregs[REG_R9];
  out->r10 = (uint64_t)uc->uc_mcontext.gregs[REG_R10];
  out->r11 = (uint64_t)uc->uc_mcontext.gregs[REG_R11];
  out->rbp = (uint64_t)uc->uc_mcontext.gregs[REG_RBP];
  out->mc_addr = (uint64_t)uc->uc_mcontext.gregs[REG_CR2];
  out->trapno = (uint32_t)uc->uc_mcontext.gregs[REG_TRAPNO];
  out->err = (uint64_t)uc->uc_mcontext.gregs[REG_ERR];
  out->valid = 1;
  return 1;
#else
  return 0;
#endif
}
