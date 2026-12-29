// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#include "trace_session.h"
#include "trace_ring.h"
#include "slx_limits.h"
#include "slx.h" /* slx_cur(): the current guest TCB (trace slot + depth) */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#define TRACE_THREADS 128
#define TRACE_CRASH_MAX_OTHER_RINGS 15
#define TRACE_DEPTH SLX_SIDE_STACK
struct trace_thread {
  _Atomic unsigned state; /* 0 unpublished, 1 live, 2 retired */
  _Atomic uint64_t active[TRACE_DEPTH];
  trace_ring ring;
};
/* Never recycle: a concurrent fatal snapshot cannot race with initialization
 * or free. Bound is lifetime threads, not concurrently running threads.
 * Exhaustion is explicit in the output. Approx. 2 MiB, touched only if enabled. */
static trace_thread threads[TRACE_THREADS];
static _Atomic unsigned claimed, exhausted, enabled, dumping, configuring;
static _Atomic int output_fd = -1;
static _Atomic int emergency_fd = -1;
static _Atomic unsigned emergency_dumping;

int trace_session_names(const char* const* names, unsigned count) {
  int saved = errno, error = 0;
  int fd = atomic_load_explicit(&output_fd, memory_order_acquire);
  if (fd < 0) return 0;
  if (atomic_exchange_explicit(&dumping, 1, memory_order_acquire)) return EBUSY;
  for (unsigned i = 0; !error && i < count; ++i) {
    char line[256];
    int n = snprintf(line, sizeof line, "IMPORT %u %.220s\n", i, names[i] ? names[i] : "?");
    error = n < 0 ? EIO : trace_write_bytes(fd, line, (size_t)n);
  }
  atomic_store_explicit(&dumping, 0, memory_order_release);
  errno = saved;
  return error;
}

int trace_session_open(const char* path) {
  int saved = errno, error = 0;
  if (atomic_exchange_explicit(&configuring, 1, memory_order_acquire)) return EBUSY;
  if (!path) {
    atomic_store_explicit(&enabled, 0, memory_order_release);
    error = trace_session_dump();
  } else if (atomic_load_explicit(&output_fd, memory_order_acquire) >= 0) {
    error = EALREADY;
  } else {
    char fallback[1024];
    int n = snprintf(fallback, sizeof fallback, "%s.emergency", path);
    if (n < 0 || (size_t)n >= sizeof fallback) error = ENAMETOOLONG;
    else {
      int emergency = open(fallback, O_CREAT | O_TRUNC | O_WRONLY, 0600);
      if (emergency < 0) error = errno;
      else {
        int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (fd < 0) { error = errno; close(emergency); }
        else {
          atomic_store_explicit(&emergency_fd, emergency, memory_order_release);
          atomic_store_explicit(&output_fd, fd, memory_order_release);
          atomic_store_explicit(&enabled, 1, memory_order_release);
        }
      }
    }
  }
  atomic_store_explicit(&configuring, 0, memory_order_release);
  errno = saved;
  return error;
}
trace_thread* trace_session_register(void) {
  if (!atomic_load_explicit(&enabled, memory_order_acquire)) return 0;
  unsigned n = atomic_fetch_add_explicit(&claimed, 1, memory_order_relaxed);
  if (n >= TRACE_THREADS) {
    atomic_fetch_add_explicit(&exhausted, 1, memory_order_relaxed);
    return 0;
  }
  trace_thread* t = &threads[n];
  trace_ring_init(&t->ring);
  atomic_store_explicit(&t->state, 1, memory_order_release);
  return t;
}
void trace_session_retire(trace_thread* t) {
  if (t) atomic_store_explicit(&t->state, 2, memory_order_release);
}
void trace_session_enter(trace_thread* t, uint64_t id, uint64_t depth, uint64_t caller) {
  if (!t || !atomic_load_explicit(&enabled, memory_order_relaxed)) return;
  if (depth && depth <= TRACE_DEPTH)
    atomic_store_explicit(&t->active[depth - 1], id, memory_order_relaxed);
  trace_ring_record(&t->ring, TRACE_ENTRY, id, depth, caller, 0);
}
void trace_session_return(trace_thread* t, uint64_t depth, uint64_t value, int error) {
  if (!t || !atomic_load_explicit(&enabled, memory_order_relaxed)) return;
  uint64_t id = depth && depth <= TRACE_DEPTH
    ? atomic_load_explicit(&t->active[depth - 1], memory_order_relaxed) : UINT64_MAX;
  trace_ring_record(&t->ring, TRACE_RETURN, id, depth, value, error);
}
trace_thread* trace_session_active(void) {
  slx_tcb* t = slx_cur();
  return t ? t->trace : 0;
}
uint64_t trace_session_active_import(const trace_thread* t, unsigned slot) {
  if (!t || slot >= TRACE_DEPTH) return UINT64_MAX;
  return atomic_load_explicit(&t->active[slot], memory_order_acquire);
}
void trace_session_arg(uint16_t import_idx, uintptr_t argv0, uintptr_t guest_ra) {
  slx_tcb* t = slx_cur();
  if (!t || !t->trace || !atomic_load_explicit(&enabled, memory_order_relaxed)) return;
  trace_ring_record(&t->trace->ring, SLX_TRACE_KIND_ARG, import_idx, t->depth,
                    (uint64_t)argv0, (int64_t)(uintptr_t)guest_ra);
}
static int dump(int crash, int sig, uintptr_t address, uintptr_t context) {
  int saved = errno;
  int fd = atomic_load_explicit(&output_fd, memory_order_acquire);
  if (fd < 0) return 0;
  _Atomic unsigned* guard = &dumping;
  if (atomic_exchange_explicit(guard, 1, memory_order_acquire)) {
    if (!crash) return EBUSY;
    /* A signal can interrupt a normal dump/dictionary write on this thread.
     * Never wait for it, and never interleave into its partially written line.
     * The separately opened emergency file is reserved for this path. */
    guard = &emergency_dumping;
    if (atomic_exchange_explicit(guard, 1, memory_order_acquire)) return EBUSY;
    fd = atomic_load_explicit(&emergency_fd, memory_order_acquire);
  }
  int error = crash ? trace_ring_crash_header(fd, sig, address, context) : 0;
  /* Exhaustion is an explicit marker; the numeric count remains inspectable
   * in memory, and every successful slot has a stable numeric identity. */
  if (!error && atomic_load_explicit(&exhausted, memory_order_relaxed)) {
    static const char warning[] = "TRACE1 thread_pool_exhausted\n";
    error = trace_write_bytes(fd, warning, sizeof warning - 1);
  }
  if (!error && crash) {
    /* Best-effort bounded crash dump: the crashing thread's ring first, then
     * at most TRACE_CRASH_MAX_OTHER_RINGS other rings. sr-launch's heartbeat
     * watchdog is the hard backstop if this fatal-path dump ever stalls. */
    slx_tcb* cur = slx_cur();
    trace_thread* self = cur ? cur->trace : 0;
    int self_i = -1;
    if (self)
      for (unsigned i = 0; i < TRACE_THREADS; ++i)
        if (self == &threads[i]) { self_i = (int)i; break; }
    unsigned other_dumped = 0;
    if (self_i >= 0 && atomic_load_explicit(&threads[self_i].state, memory_order_acquire)) {
      error = trace_ring_dump(&threads[self_i].ring, fd, (uint64_t)self_i + 1);
    }
    /* Live rings newest-first, then retired rings newest-first. Cap other
     * rings independently of whether the self ring was found. */
    for (int pass = 0; !error && pass < 2; ++pass) {
      const unsigned want = pass == 0 ? 1u : 2u;
      for (unsigned n = TRACE_THREADS;
           !error && n > 0 && other_dumped < (unsigned)TRACE_CRASH_MAX_OTHER_RINGS; --n) {
        const unsigned i = n - 1;
        if ((int)i == self_i) continue;
        if (atomic_load_explicit(&threads[i].state, memory_order_acquire) != want) continue;
        error = trace_ring_dump(&threads[i].ring, fd, i + 1);
        ++other_dumped;
      }
    }
  } else if (!error) {
    for (unsigned i = 0; !error && i < TRACE_THREADS; ++i)
      if (atomic_load_explicit(&threads[i].state, memory_order_acquire))
        error = trace_ring_dump(&threads[i].ring, fd, i + 1);
  }
  if (!error) {
    static const char end[] = "TRACE1 end\n";
    error = trace_write_bytes(fd, end, sizeof end - 1);
  }
  atomic_store_explicit(guard, 0, memory_order_release);
  errno = saved;
  return error;
}
int trace_session_dump(void) { return dump(0, 0, 0, 0); }
int trace_session_crash(int sig, uintptr_t address, uintptr_t context) {
  return dump(1, sig, address, context);
}
