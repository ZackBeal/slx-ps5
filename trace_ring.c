// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#include "trace_ring.h"
#include "slx.h"
#include <errno.h>
#include <unistd.h>

/* Weak fallbacks so this file links without slx.c (host tests): the real
 * strong definitions in slx.c (or a test override) win when present. */
__attribute__((weak)) uintptr_t slx_guest_base(void) { return 0; }
__attribute__((weak)) size_t slx_guest_size(void) { return 0; }

_Static_assert(__atomic_always_lock_free(8, 0), "64-bit atomics must be lock-free");
_Static_assert(__atomic_always_lock_free(4, 0), "32-bit atomics must be lock-free");

void trace_ring_init(trace_ring* r) {
  atomic_init(&r->busy, 0);
  atomic_init(&r->head, 0);
  atomic_init(&r->dropped, 0);
  for (unsigned i = 0; i < TRACE_RING_CAPACITY; ++i) {
    trace_slot* s = &r->slots[i];
    atomic_init(&s->version, 0);
    atomic_init(&s->sequence, 0);
    atomic_init(&s->value, 0);
    atomic_init(&s->import_id, 0);
    atomic_init(&s->depth, 0);
    atomic_init(&s->kind, 0);
    atomic_init(&s->error, 0);
  }
}

int trace_ring_record(trace_ring* r, unsigned kind, uint64_t id, uint64_t depth,
                      uint64_t value, int64_t error) {
  if (atomic_exchange_explicit(&r->busy, 1, memory_order_acquire)) {
    atomic_fetch_add_explicit(&r->dropped, 1, memory_order_relaxed);
    return 0;
  }
  uint64_t n = atomic_load_explicit(&r->head, memory_order_relaxed) + 1;
  trace_slot* s = &r->slots[(n - 1) % TRACE_RING_CAPACITY];
  /* Release fence after invalidation + acquire fence before reader's final
   * validation: if any payload load sees a new store, validation must see
   * the invalidation or a later version. All payload accesses are atomic. */
  atomic_store_explicit(&s->version, n * 2 - 1, memory_order_relaxed);
  atomic_thread_fence(memory_order_release);
  atomic_store_explicit(&s->sequence, n, memory_order_relaxed);
  atomic_store_explicit(&s->value, value, memory_order_relaxed);
  atomic_store_explicit(&s->import_id, id, memory_order_relaxed);
  atomic_store_explicit(&s->depth, depth, memory_order_relaxed);
  atomic_store_explicit(&s->kind, kind, memory_order_relaxed);
  atomic_store_explicit(&s->error, (uint64_t)error, memory_order_relaxed);
  atomic_store_explicit(&s->version, n * 2, memory_order_release);
  atomic_store_explicit(&r->head, n, memory_order_release);
  atomic_store_explicit(&r->busy, 0, memory_order_release);
  return 1;
}

int trace_ring_snapshot(const trace_ring* r, uint64_t n, trace_event* out) {
  const trace_slot* s = &r->slots[(n - 1) % TRACE_RING_CAPACITY];
  uint64_t version = atomic_load_explicit(&s->version, memory_order_acquire);
  if (!n || version != n * 2) return 0;
  trace_event e;
  e.sequence = atomic_load_explicit(&s->sequence, memory_order_relaxed);
  e.value = atomic_load_explicit(&s->value, memory_order_relaxed);
  e.import_id = atomic_load_explicit(&s->import_id, memory_order_relaxed);
  e.depth = atomic_load_explicit(&s->depth, memory_order_relaxed);
  e.kind = atomic_load_explicit(&s->kind, memory_order_relaxed);
  e.error = atomic_load_explicit(&s->error, memory_order_relaxed);
  atomic_thread_fence(memory_order_acquire);
  if (atomic_load_explicit(&s->version, memory_order_relaxed) != version ||
      e.sequence != n) return 0;
  *out = e;
  return 1;
}

static char* text(char* p, const char* s) {
  while (*s) *p++ = *s++;
  return p;
}
static char* number(char* p, uint64_t n) {
  char digits[20];
  unsigned count = 0;
  do { digits[count++] = '0' + n % 10; n /= 10; } while (n);
  while (count) *p++ = digits[--count];
  return p;
}
static char* field(char* p, const char* name, uint64_t n) {
  return number(text(p, name), n);
}
static char* hexnum(char* p, uint64_t n) {
  char digits[16];
  unsigned count = 0;
  do {
    unsigned d = (unsigned)(n & 0xf);
    digits[count++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    n >>= 4;
  } while (n);
  while (count) *p++ = digits[--count];
  return p;
}
/* " (soloist+0xHEX)" when v lies in the mapped guest image. */
static char* soloist_off(char* p, uint64_t v) {
  const uintptr_t base = slx_guest_base();
  const size_t size = slx_guest_size();
  if (size && v >= base && v - base < size) {
    p = hexnum(text(p, " (soloist+0x"), v - base);
    p = text(p, ")");
  }
  return p;
}
static int output(int fd, const char* p, size_t len) {
  unsigned interruptions = 0;
  while (len) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR && ++interruptions <= 16) continue;
      return errno;
    }
    if (!n) return EIO;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}
int trace_write_bytes(int fd, const char* bytes, size_t length) {
  int saved = errno;
  int error = output(fd, bytes, length);
  errno = saved;
  return error;
}
int trace_ring_crash_header(int fd, int signal_number, uintptr_t fault_address,
                            uintptr_t context) {
  int saved = errno;
  char buf[160];
  char* p = field(buf, "CRASH signal=", (uint64_t)(int64_t)signal_number);
  p = field(p, " fault_address=", fault_address);
  p = field(p, " context=", context);
  *p++ = '\n';
  int error = output(fd, buf, (size_t)(p - buf));
  errno = saved;
  return error;
}
int trace_ring_dump(const trace_ring* r, int fd, uint64_t thread_id) {
  int saved = errno;
  /* Eight fields (ARG adds guest_ra + soloist offsets): < 512 bytes. */
  char buf[512], *p = buf;
  uint64_t head = atomic_load_explicit(&r->head, memory_order_acquire);
  p = field(p, "TRACE1 thread=", thread_id);
  p = field(p, " dropped=", atomic_load_explicit(&r->dropped, memory_order_relaxed));
  *p++ = '\n';
  int error = output(fd, buf, (size_t)(p - buf));
  uint64_t first = head > TRACE_RING_CAPACITY ? head - TRACE_RING_CAPACITY + 1 : 1;
  for (uint64_t n = first; !error && n && n <= head; ++n) {
    trace_event e;
    if (!trace_ring_snapshot(r, n, &e)) continue;
    p = field(buf, "thread=", thread_id);
    p = field(p, " seq=", e.sequence);
    p = field(p, " kind=", e.kind);
    p = field(p, " import=", e.import_id);
    p = field(p, " depth=", e.depth);
    p = hexnum(text(p, " value=0x"), e.value);
    p = soloist_off(p, e.value);
    if (e.kind == SLX_TRACE_KIND_ARG) {
      /* ARG carries the guest return address in the error field. */
      p = hexnum(text(p, " guest_ra=0x"), e.error);
      p = soloist_off(p, e.error);
    } else {
      p = field(p, " errno_bits=", e.error);
    }
    *p++ = '\n';
    error = output(fd, buf, (size_t)(p - buf));
  }
  errno = saved;
  return error;
}
