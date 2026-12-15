// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Host tests for crash_ctx.h. The PS5 decoder is always compiled in, so the
 * full verified live layout (uc_mcontext at byte 64 of the ucontext_t, 48
 * bytes past the SDK offset 16) is exercised here on any host. */
#undef NDEBUG
#include "crash_ctx.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>

/* Verified PS5 byte offsets, absolute from the ucontext_t base. Kept as
 * literals here on purpose: if the header offsets drift, this test fails. */
enum {
  OFF_RDI = 72, OFF_RSI = 80, OFF_RDX = 88, OFF_RCX = 96,
  OFF_R8 = 104, OFF_R9 = 112, OFF_RAX = 120, OFF_RBX = 128,
  OFF_RBP = 136, OFF_R10 = 144, OFF_R11 = 152, OFF_TRAPNO = 192,
  OFF_ADDR = 200, OFF_ERR = 216, OFF_RIP = 224, OFF_RSP = 248,
};

static void put_u32_le(unsigned char* buf, unsigned off, uint32_t v) {
  for (int i = 0; i < 4; ++i) buf[off + i] = (unsigned char)(v >> (i * 8));
}

static void put_u64_le(unsigned char* buf, unsigned off, uint64_t v) {
  for (int i = 0; i < 8; ++i) buf[off + i] = (unsigned char)(v >> (i * 8));
}

static void fill_ps5(unsigned char* buf) {
  memset(buf, 0, 512);
  put_u64_le(buf, OFF_RDI, 0x1111111111111001ull);
  put_u64_le(buf, OFF_RSI, 0x2222222222222002ull);
  put_u64_le(buf, OFF_RDX, 0x3333333333333003ull);
  put_u64_le(buf, OFF_RCX, 0x4444444444444004ull);
  put_u64_le(buf, OFF_R8, 0x5555555555555005ull);
  put_u64_le(buf, OFF_R9, 0x6666666666666006ull);
  put_u64_le(buf, OFF_RAX, 0x7777777777777007ull);
  put_u64_le(buf, OFF_RBX, 0x8888888888888008ull);
  put_u64_le(buf, OFF_RBP, 0x9999999999999009ull);
  put_u64_le(buf, OFF_R10, 0xaaaaaaaaaaaaaaaaull);
  put_u64_le(buf, OFF_R11, 0xbbbbbbbbbbbbbbbull);
  put_u32_le(buf, OFF_TRAPNO, 0x0000000cu);
  put_u64_le(buf, OFF_ADDR, 0xcccccccccccccc0cull);
  put_u64_le(buf, OFF_ERR, 0x123456789abcdef6ull);
  put_u64_le(buf, OFF_RIP, 0xdddddddddddddd0dull);
  put_u64_le(buf, OFF_RSP, 0xeeeeeeeeeeeeee0eull);
}

static void check_ps5(const slx_crash_regs* r) {
  assert(r->valid == 1);
  assert(r->rdi == 0x1111111111111001ull);
  assert(r->rsi == 0x2222222222222002ull);
  assert(r->rdx == 0x3333333333333003ull);
  assert(r->rcx == 0x4444444444444004ull);
  assert(r->r8 == 0x5555555555555005ull);
  assert(r->r9 == 0x6666666666666006ull);
  assert(r->rax == 0x7777777777777007ull);
  assert(r->rbx == 0x8888888888888008ull);
  assert(r->rbp == 0x9999999999999009ull);
  assert(r->r10 == 0xaaaaaaaaaaaaaaaaull);
  assert(r->r11 == 0xbbbbbbbbbbbbbbbull);
  assert(r->mc_addr == 0xcccccccccccccc0cull);
  assert(r->trapno == 0x0000000cu);
  assert(r->err == 0x123456789abcdef6ull);
  assert(r->rip == 0xdddddddddddddd0dull);
  assert(r->rsp == 0xeeeeeeeeeeeeee0eull);
}

static void check_zeroed(const slx_crash_regs* r) {
  assert(r->valid == 0);
  assert(r->rip == 0 && r->rsp == 0 && r->rax == 0 && r->rbx == 0);
  assert(r->rcx == 0 && r->rdx == 0 && r->rdi == 0 && r->rsi == 0);
  assert(r->r8 == 0 && r->r9 == 0 && r->r10 == 0 && r->r11 == 0);
  assert(r->rbp == 0 && r->mc_addr == 0);
  assert(r->trapno == 0 && r->err == 0);
}

int main(void) {
  slx_crash_regs r;
  unsigned char buf[512];

  /* NULL handling: both decoders zero *out and return 0, and a NULL out is
   * accepted without crashing. */
  memset(&r, 0xff, sizeof r);
  assert(slx_decode_ps5_ucontext(NULL, &r) == 0);
  check_zeroed(&r);
  unsigned char dummy[256];
  memset(dummy, 0, sizeof dummy);
  assert(slx_decode_ps5_ucontext(dummy, NULL) == 0);
  memset(&r, 0xff, sizeof r);
  assert(slx_decode_ucontext(NULL, &r) == 0);
  check_zeroed(&r);
  assert(slx_decode_ucontext(dummy, NULL) == 0);
  assert(slx_read_u32_le(NULL) == 0);
  assert(slx_read_u64_le(NULL) == 0);

  /* Byte-wise little-endian reader: byte order and unaligned access. */
  unsigned char le[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                          0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88};
  assert(slx_read_u64_le(le) == 0x0807060504030201ull);
  assert(slx_read_u64_le(le + 1) == 0x8108070605040302ull);
  assert(slx_read_u64_le(le + 3) == 0x8382810807060504ull);
  assert(slx_read_u32_le(le) == 0x04030201u);
  assert(slx_read_u32_le(le + 1) == 0x05040302u);
  assert(slx_read_u32_le(le + 3) == 0x07060504u);

  /* Full PS5 buffer, uc_mcontext at byte 64: every field decodes. */
  fill_ps5(buf);
  assert(slx_decode_ps5_ucontext(buf, &r) == 1);
  check_ps5(&r);

  /* Same buffer at an unaligned address. */
  unsigned char big[512 + 8];
  memset(big, 0, sizeof big);
  fill_ps5(big + 3);
  assert(slx_decode_ps5_ucontext(big + 3, &r) == 1);
  check_ps5(&r);

  /* Zero-padding regression: bytes 16..63 (where the SDK layout would put
   * mc_* fields, and the 48-byte gap before the real ones) are zero. A
   * decoder using the SDK offsets would read zeros here; the PS5 decoder
   * must still return the real values from offsets 64 and up. */
  memset(buf, 0xff, sizeof buf);
  fill_ps5(buf);
  memset(buf + 16, 0, 48); /* offsets 16..63 zeroed */
  assert(slx_read_u64_le(buf + 16 + 8) == 0); /* old-layout rdi slot is zero */
  assert(slx_decode_ps5_ucontext(buf, &r) == 1);
  check_ps5(&r);
  assert(r.rip != 0 && r.rsp != 0 && r.rdi != 0);

#if defined(SLX_PS5)
  /* Dispatch check under SLX_PS5: slx_decode_ucontext must route to PS5. */
  memset(&r, 0, sizeof r);
  assert(slx_decode_ucontext(buf, &r) == 1);
  check_ps5(&r);
#elif defined(__linux__)
  /* Host decoder on Linux: gregs fields land in the matching slots. */
  ucontext_t uc;
  memset(&uc, 0, sizeof uc);
  uc.uc_mcontext.gregs[REG_RIP] = (greg_t)0x1000 + 13;
  uc.uc_mcontext.gregs[REG_RSP] = (greg_t)0x1000 + 14;
  uc.uc_mcontext.gregs[REG_RAX] = (greg_t)0x1000 + 7;
  uc.uc_mcontext.gregs[REG_RBX] = (greg_t)0x1000 + 8;
  uc.uc_mcontext.gregs[REG_RCX] = (greg_t)0x1000 + 4;
  uc.uc_mcontext.gregs[REG_RDX] = (greg_t)0x1000 + 3;
  uc.uc_mcontext.gregs[REG_RDI] = (greg_t)0x1000 + 1;
  uc.uc_mcontext.gregs[REG_RSI] = (greg_t)0x1000 + 2;
  uc.uc_mcontext.gregs[REG_R8] = (greg_t)0x1000 + 5;
  uc.uc_mcontext.gregs[REG_R9] = (greg_t)0x1000 + 6;
  uc.uc_mcontext.gregs[REG_R10] = (greg_t)0x1000 + 10;
  uc.uc_mcontext.gregs[REG_R11] = (greg_t)0x1000 + 11;
  uc.uc_mcontext.gregs[REG_RBP] = (greg_t)0x1000 + 9;
  uc.uc_mcontext.gregs[REG_CR2] = (greg_t)0x1000 + 12;
  uc.uc_mcontext.gregs[REG_TRAPNO] = (greg_t)0x0000000c;
  uc.uc_mcontext.gregs[REG_ERR] = (greg_t)0x123456789abcdef6ull;
  assert(slx_decode_ucontext(&uc, &r) == 1);
  assert(r.valid == 1);
  assert(r.rip == (uint64_t)(0x1000 + 13) && r.rsp == (uint64_t)(0x1000 + 14));
  assert(r.rax == (uint64_t)(0x1000 + 7) && r.rbx == (uint64_t)(0x1000 + 8));
  assert(r.rcx == (uint64_t)(0x1000 + 4) && r.rdx == (uint64_t)(0x1000 + 3));
  assert(r.rdi == (uint64_t)(0x1000 + 1) && r.rsi == (uint64_t)(0x1000 + 2));
  assert(r.r8 == (uint64_t)(0x1000 + 5) && r.r9 == (uint64_t)(0x1000 + 6));
  assert(r.r10 == (uint64_t)(0x1000 + 10) && r.r11 == (uint64_t)(0x1000 + 11));
  assert(r.rbp == (uint64_t)(0x1000 + 9) && r.mc_addr == (uint64_t)(0x1000 + 12));
  assert(r.trapno == 0x0000000cu);
  assert(r.err == 0x123456789abcdef6ull);
#endif

  puts("crash_ctx_test: ok");
  return 0;
}
