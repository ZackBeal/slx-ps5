// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Kept separate from the platform loader so host tests execute these exact
 * production hooks, with only TLS lookup and errno ABI translation supplied
 * by the harness. */
#include "slx.h"
#include "trace_session.h"
#include <errno.h>
#include <time.h>

int64_t slx_slow_ns = -1;
_Atomic uint64_t slx_hb_tick;
extern const char* slx_import_name[SLX_MAX_IMPORTS];
static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}
void slx_pre_call(void) {
  atomic_fetch_add_explicit(&slx_hb_tick, 1, memory_order_relaxed);  /* guest-progress heartbeat */
  slx_tcb* t = slx_cur();
  if (!t) __builtin_trap();
  if (slx_slow_ns > 0) t->call_start_ns = now_ns();
  errno = slx_errno_to_host(t->guest_errno);
  uint64_t caller = t->depth && t->depth <= SLX_SIDE_STACK ? t->side[t->depth - 1] : 0;
  trace_session_enter(t->trace, t->idx, t->depth, caller);
}
slx_tcb* slx_post_call(uint64_t rax) {
  slx_tcb* t = slx_cur();
  if (!t) __builtin_trap();
  const int e = errno;
  t->guest_errno = slx_errno_to_linux(e);
  if (slx_slow_ns > 0 && t->call_start_ns) {
    const uint64_t d = now_ns() - t->call_start_ns;
    if ((int64_t)d > slx_slow_ns)
      slx_log("slow call: %s took %.1f ms (thread tcb %p)",
              t->idx < SLX_MAX_IMPORTS && slx_import_name[t->idx] ? slx_import_name[t->idx] : "?",
              d / 1e6, (void*)t);
  }
  trace_session_return(t->trace, t->depth, rax, t->guest_errno);
  errno = e;
  return t;
}
