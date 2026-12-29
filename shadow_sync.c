// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Shadow sync tables: one host pthread object per guest sync object.
 *
 * LOCK ORDERING (hard rule): g_shadow_table_mu guards ONLY the tables.
 * It is held across lookup + refcount changes, and ALWAYS released before
 * calling any host pthread_mutex/cond/rwlock routine (init, lock, wait,
 * destroy, ...). A slot being created or destroyed sits in state RETIRING
 * with the lock released while the host call runs, so a concurrent destroy
 * sees EBUSY and a concurrent insert spins (sched_yield) until the slot
 * turns LIVE or TOMBSTONE. Idle eviction holds slots in EVICTING during its
 * host destroy: insert and destroy spin on EVICTING until it resolves.
 * Host objects are fully initialised before their slot is marked LIVE.
 *
 * Tables are fixed SHADOW_SLOTS-slot open-addressed (linear probing) hashes.
 * Tombstones keep probe chains intact after destroy; inserts reuse the
 * first tombstone seen once the key is known absent. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "shadow_sync.h"
#include "shims.h"
#include "slx.h"

#define SHADOW_SLOTS 16384u
#define SHADOW_MASK (SHADOW_SLOTS - 1u)
#define SHADOW_FILL_LOG 12288u /* 75% */

enum { SS_EMPTY = 0, SS_LIVE = 1, SS_TOMBSTONE = 2, SS_RETIRING = 3, SS_EVICTING = 4 };

typedef struct {
  uintptr_t guest_key;
  uint32_t refcount;
  uint32_t state;
  void* host_object;
  int host_clock; /* SHADOW_COND: host clock the cond was created with */
  uint64_t last_epoch; /* shadow epoch last touched (insert/get/release) */
  uint8_t evictable;   /* SHADOW_MUTEX: provably reconstructible implicit normal mutex */
} shadow_slot;

typedef struct {
  shadow_slot slots[SHADOW_SLOTS];
  uint32_t live_count;
  uint32_t tomb_count;
  uint32_t retire_count;
  uint32_t evictable_count;
  uint32_t evict_cursor;
  uint64_t creates;
  uint64_t destroys;
  uint64_t create_errs;
  uint64_t busy_destroys;
  uint64_t rehashes;
  uint64_t evictions;
  uint64_t evict_fails;
  uint64_t last_rehash_ns;
  uint32_t max_probe_len;
} shadow_table;

static _Atomic uint64_t g_shadow_epoch = 1;

uint64_t shadow_advance_epoch(void) {
  return atomic_fetch_add_explicit(&g_shadow_epoch, 1, memory_order_relaxed) + 1;
}

static shadow_table g_mutex_table;
static shadow_table g_cond_table;
static shadow_table g_rwlock_table;
static pthread_mutex_t g_shadow_table_mu = PTHREAD_MUTEX_INITIALIZER;

/* Rehash scratch stays off the stack (SHADOW_SLOTS slots is too large for
 * some guest thread stacks) and is only touched with g_shadow_table_mu held. */
static shadow_slot g_rehash_scratch[SHADOW_SLOTS];

/* Rate-limited diagnostic logs (busy destroy, release mismatch):
 * log the first event, then every SHADOW_LOG_EVERY-th, reporting how many
 * were suppressed since the previous log line. Counters are per reason and are
 * only touched with g_shadow_table_mu held (shadow_log_gate requires it). */
#define SHADOW_LOG_EVERY 64u
static uint64_t g_busy_destroy_count;
static uint64_t g_release_mismatch_count; /* wraps at UINT64_MAX; accepted for process lifetime (log cadence only) */
static uint64_t g_probe_exhausted_count;
static uint64_t g_create_err_count;

static int shadow_log_gate(uint64_t* counter, uint64_t* suppressed, uint64_t* total) {
  const uint64_t n = ++*counter;
  *total = n;
  if (n == 1) { *suppressed = 0; return 1; }
  if ((n - 1) % SHADOW_LOG_EVERY == 0) { *suppressed = SHADOW_LOG_EVERY - 1; return 1; }
  *suppressed = (n - 1) % SHADOW_LOG_EVERY;
  return 0;
}

static shadow_table* table_for(shadow_kind kind) {
  switch (kind) {
    case SHADOW_COND: return &g_cond_table;
    case SHADOW_RWLOCK: return &g_rwlock_table;
    case SHADOW_MUTEX: default: return &g_mutex_table;
  }
}

static const char* kind_name(shadow_kind kind) {
  switch (kind) {
    case SHADOW_COND: return "cond";
    case SHADOW_RWLOCK: return "rwlock";
    case SHADOW_MUTEX: default: return "mutex";
  }
}

/* Splitmix-style finalizer: guest addresses are page-aligned and similar. */
static size_t hash_key(uintptr_t key) {
  uint64_t x = (uint64_t)key;
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return (size_t)x & SHADOW_MASK;
}

static size_t host_object_size(shadow_kind kind) {
  switch (kind) {
    case SHADOW_COND: return sizeof(pthread_cond_t);
    case SHADOW_RWLOCK: return sizeof(pthread_rwlock_t);
    case SHADOW_MUTEX: default: return sizeof(pthread_mutex_t);
  }
}

/* Locked: exact slot for key in LIVE/RETIRING/EVICTING, else NULL.
 * *exhausted is set when every probe was occupied (full table, key absent). */
static shadow_slot* find_locked(shadow_table* t, uintptr_t key, int* exhausted) {
  const size_t start = hash_key(key);
  *exhausted = 0;
  for (uint32_t p = 0; p < SHADOW_SLOTS; ++p) {
    shadow_slot* s = &t->slots[(start + p) & SHADOW_MASK];
    if (p + 1 > t->max_probe_len) t->max_probe_len = p + 1;
    if (s->state == SS_EMPTY) return 0;
    if ((s->state == SS_LIVE || s->state == SS_RETIRING || s->state == SS_EVICTING) &&
        s->guest_key == key)
      return s;
  }
  *exhausted = 1;
  return 0;
}

static uint64_t monotonic_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

#define SHADOW_REHASH_MIN_INTERVAL_NS 5000000000ull

/* Locked: compact tombstones in place, preserving LIVE slots verbatim (the
 * host objects, refcounts and cond clock/flags are untouched: no host
 * pthread calls, allocation or logging happen here). Resets max_probe_len
 * and recomputes it for the rebuilt chains. */
static void shadow_rehash_locked(shadow_table* t) {
  t->max_probe_len = 0;
  for (uint32_t i = 0; i < SHADOW_SLOTS; ++i) {
    shadow_slot* s = &g_rehash_scratch[i];
    s->guest_key = 0;
    s->refcount = 0;
    s->state = SS_EMPTY;
    s->host_object = 0;
    s->host_clock = 0;
    s->last_epoch = 0;
    s->evictable = 0;
  }
  for (uint32_t i = 0; i < SHADOW_SLOTS; ++i) {
    const shadow_slot* src = &t->slots[i];
    if (src->state != SS_LIVE) continue;
    size_t idx = hash_key(src->guest_key);
    uint32_t probe = 1;
    while (g_rehash_scratch[idx].state != SS_EMPTY) {
      idx = (idx + 1) & SHADOW_MASK;
      ++probe;
    }
    if (probe > t->max_probe_len) t->max_probe_len = probe;
    g_rehash_scratch[idx] = *src;
  }
  memcpy(t->slots, g_rehash_scratch, sizeof t->slots);
  t->tomb_count = 0;
  t->rehashes++;
  t->last_rehash_ns = monotonic_ns();
}

/* Locked: compaction with interval and occupancy guards. Returns 1 if it ran. */
static int maybe_rehash_locked(shadow_table* t) {
  if (t->retire_count != 0) return 0;
  if (t->tomb_count < SHADOW_SLOTS / 4) return 0;
  if ((uint64_t)t->live_count + t->tomb_count < (uint64_t)(SHADOW_SLOTS * 3) / 4) {
    if (t->last_rehash_ns != 0) {
      const uint64_t now = monotonic_ns();
      if (now <= t->last_rehash_ns || now - t->last_rehash_ns < SHADOW_REHASH_MIN_INTERVAL_NS)
        return 0;
    }
  }
  shadow_rehash_locked(t);
  return 1;
}

static uint32_t load32_at(const uint8_t* base, size_t off) {
  uint32_t v = 0;
  memcpy(&v, base + off, sizeof v);
  return v;
}

/* glibc guest pthread_mutex_t is 40 bytes with __kind at offset 16:
 * 0 normal, 1 recursive, 2 errorcheck, 3 adaptive. Any other recognised
 * small kind, or stray non-zero bytes, is logged and treated as default.
 * Kinds with bits above the low 3 (robust/shared/timed encodings) are
 * rejected: we do not support them. Returns the Linux kind, or -1. */
static int mutex_kind_from_guest(uintptr_t key, const void* guest_bytes) {
  if (!guest_bytes) return 0;
  const uint8_t* b = (const uint8_t*)guest_bytes;
  uint8_t copy[40];
  memcpy(copy, b, sizeof copy);
  int all_zero = 1;
  for (size_t i = 0; i < sizeof copy; ++i) all_zero &= copy[i] == 0;
  if (all_zero) return 0;
  const uint32_t kind = load32_at(copy, 16);
  if (kind & ~7u) {
    slx_log("shadow: rejecting robust/shared static mutex at %p kind=%u", (void*)(uintptr_t)key, kind);
    errno = ENOTSUP;
    return -1;
  }
  int known = kind <= 3;
  if (known) {
    for (size_t i = 0; i < sizeof copy; ++i) {
      if (i >= 16 && i < 20) continue; /* the __kind field itself */
      if (copy[i]) { known = 0; break; }
    }
  }
  if (!known) {
    slx_log("shadow: unknown static mutex layout at %p, treating as default", (void*)(uintptr_t)key);
    return 0;
  }
  return (int)kind;
}

/* Candidate predicate at first-use creation, computed from the bytes handed
 * to shadow_get_or_insert: only implicit all-zero guest mutex bytes
 * (guest_bytes == guest_key, the exact PTHREAD_MUTEX_INITIALIZER /
 * std::mutex image) are provably safe to reconstruct after eviction. */
static uint8_t mutex_evictable_at_create(uintptr_t guest_key, const void* guest_bytes) {
  if (!guest_bytes || guest_bytes != (const void*)guest_key) return 0;
  uint8_t copy[40];
  memcpy(copy, guest_bytes, sizeof copy);
  for (size_t i = 0; i < sizeof copy; ++i)
    if (copy[i]) return 0;
  return 1;
}

/* Guest cond clock tag (see shims_core.c COND_TAG): {0x51c0, linux clock}
 * at offset 40. Static zero conds and missing tags mean realtime. */
static int cond_clock_from_guest(const void* guest_bytes) {
  if (!guest_bytes) return CLOCK_REALTIME;
  const uint32_t tag0 = load32_at((const uint8_t*)guest_bytes, 40);
  const uint32_t tag1 = load32_at((const uint8_t*)guest_bytes, 44);
  if (tag0 == 0x51c0u) {
    const int host = slx_clock_to_host((int)tag1);
    if (host >= 0) return host;
  }
  return CLOCK_REALTIME;
}

static int host_mutex_type(int linux_kind) {
  switch (linux_kind) {
    case 1: return PTHREAD_MUTEX_RECURSIVE;
    case 2: return PTHREAD_MUTEX_ERRORCHECK;
    case 3:
#if defined(PTHREAD_MUTEX_ADAPTIVE_NP)
      return PTHREAD_MUTEX_ADAPTIVE_NP; /* glibc name */
#elif defined(PTHREAD_MUTEX_ADAPTIVE)
      return PTHREAD_MUTEX_ADAPTIVE;
#else
      return PTHREAD_MUTEX_NORMAL; /* no adaptive type on this host */
#endif
    default: return PTHREAD_MUTEX_NORMAL;
  }
}

/* Called WITHOUT g_shadow_table_mu held. */
static int host_create(shadow_kind kind, void* host, int arg, int* out_host_clock) {
  if (out_host_clock) *out_host_clock = CLOCK_REALTIME;
  if (kind == SHADOW_MUTEX) {
    pthread_mutexattr_t a;
    int r = pthread_mutexattr_init(&a);
    if (r) return r;
    pthread_mutexattr_settype(&a, host_mutex_type(arg));
    r = pthread_mutex_init((pthread_mutex_t*)host, &a);
    pthread_mutexattr_destroy(&a);
    return r;
  }
  if (kind == SHADOW_COND) {
    pthread_condattr_t a;
    int r = pthread_condattr_init(&a);
    if (r) return r;
    const int want = arg >= 0 ? arg : CLOCK_REALTIME;
    r = pthread_condattr_setclock(&a, want);
    if (r) {
      pthread_condattr_destroy(&a);
      return r;
    }
    r = pthread_cond_init((pthread_cond_t*)host, &a);
    pthread_condattr_destroy(&a);
    if (!r && out_host_clock) *out_host_clock = want;
    return r;
  }
  return pthread_rwlock_init((pthread_rwlock_t*)host, 0);
}

/* Called WITHOUT g_shadow_table_mu held. Returns the host error number. */
static int host_destroy(shadow_kind kind, void* host) {
  switch (kind) {
    case SHADOW_COND: return pthread_cond_destroy((pthread_cond_t*)host);
    case SHADOW_RWLOCK: return pthread_rwlock_destroy((pthread_rwlock_t*)host);
    case SHADOW_MUTEX: default: return pthread_mutex_destroy((pthread_mutex_t*)host);
  }
}

void* shadow_get(shadow_kind kind, uintptr_t guest_key) {
  if (!guest_key) return 0;
  shadow_table* t = table_for(kind);
  pthread_mutex_lock(&g_shadow_table_mu);
  int exhausted = 0;
  shadow_slot* s = find_locked(t, guest_key, &exhausted);
  (void)exhausted;
  void* host = 0;
  if (s && s->state == SS_LIVE) {
    s->refcount++;
    s->last_epoch = atomic_load_explicit(&g_shadow_epoch, memory_order_relaxed);
    host = s->host_object;
  }
  pthread_mutex_unlock(&g_shadow_table_mu);
  return host;
}

void* shadow_get_or_insert(shadow_kind kind, uintptr_t guest_key, const void* guest_bytes) {
  if (!guest_key) { errno = EINVAL; return 0; }
  shadow_table* t = table_for(kind);
  /* calloc, not malloc: PS5 libc pthread_* init expects zeroed memory and
   * can return error otherwise, hitting create_err → tombstone → repeated
   * first-use entries for the same guest key. */
  void* obj = calloc(1, host_object_size(kind));
  if (!obj) { errno = ENOMEM; return 0; }
  const uint8_t evictable_create =
      kind == SHADOW_MUTEX ? mutex_evictable_at_create(guest_key, guest_bytes) : 0;
  for (;;) {
    pthread_mutex_lock(&g_shadow_table_mu);
    int exhausted = 0;
    shadow_slot* s = find_locked(t, guest_key, &exhausted);
    if (s && s->state == SS_LIVE) {
      s->refcount++;
      s->last_epoch = atomic_load_explicit(&g_shadow_epoch, memory_order_relaxed);
      void* host = s->host_object;
      pthread_mutex_unlock(&g_shadow_table_mu);
      free(obj);
      return host;
    }
    if (s && (s->state == SS_RETIRING || s->state == SS_EVICTING)) {
      /* creation, destruction or idle eviction in flight */
      pthread_mutex_unlock(&g_shadow_table_mu);
      sched_yield();
      continue;
    }
    /* Miss: reserve the first tombstone on the chain, else the empty slot
     * that ended the search. Always walk (even if exhausted==1, a destroy
     * sequence may have left reusable tombstones with no EMPTY on the path). */
    (void)exhausted;
    shadow_slot* slot = 0;
    const size_t start = hash_key(guest_key);
    for (uint32_t p = 0; p < SHADOW_SLOTS; ++p) {
      shadow_slot* c = &t->slots[(start + p) & SHADOW_MASK];
      if (p + 1 > t->max_probe_len) t->max_probe_len = p + 1;
      if (c->state == SS_EMPTY) { if (!slot) slot = c; break; }
      if (c->state == SS_TOMBSTONE && !slot) slot = c;
    }
    if (!slot) {
      uint64_t suppressed = 0, total = 0;
      const int should_log = shadow_log_gate(&g_probe_exhausted_count, &suppressed, &total);
      pthread_mutex_unlock(&g_shadow_table_mu);
      if (should_log)
        slx_log("shadow: probe exhausted for A=0x%lx suppressed=%llu total=%llu",
                (unsigned long)guest_key, (unsigned long long)suppressed, (unsigned long long)total);
      free(obj);
      errno = ENOSPC;
      return 0;
    }
    if (slot->state == SS_TOMBSTONE && t->tomb_count) t->tomb_count--;
    slot->guest_key = guest_key;
    slot->refcount = 0;
    slot->host_object = obj;
    slot->host_clock = 0;
    slot->last_epoch = 0;
    slot->evictable = 0;
    slot->state = SS_RETIRING;
    t->retire_count++;
    pthread_mutex_unlock(&g_shadow_table_mu);

    /* Create the host object with the table lock released. */
    int arg = 0, create_err = 0, host_clock = 0;
    if (kind == SHADOW_MUTEX) {
      arg = mutex_kind_from_guest(guest_key, guest_bytes);
      if (arg < 0) create_err = errno ? errno : ENOTSUP;
    } else if (kind == SHADOW_COND) {
      arg = cond_clock_from_guest(guest_bytes);
    }
    if (!create_err) create_err = host_create(kind, obj, arg, &host_clock);

    pthread_mutex_lock(&g_shadow_table_mu);
    if (slot->state != SS_RETIRING || slot->guest_key != guest_key || slot->host_object != obj) {
      /* Slot was taken over underneath us; should not happen (RETIRING
       * blocks destroy), but never publish a foreign slot. */
      pthread_mutex_unlock(&g_shadow_table_mu);
      if (!create_err) host_destroy(kind, obj);
      free(obj);
      errno = EAGAIN;
      return 0;
    }
    if (create_err) {
      slot->state = SS_TOMBSTONE;
      slot->guest_key = 0;
      slot->host_object = 0;
      slot->refcount = 0;
      slot->host_clock = 0;
      slot->last_epoch = 0;
      slot->evictable = 0;
      if (t->retire_count) t->retire_count--;
      if (t->tomb_count < SHADOW_SLOTS) t->tomb_count++;
      t->create_errs++;
      uint64_t suppressed = 0, total = 0;
      const int should_log = shadow_log_gate(&g_create_err_count, &suppressed, &total);
      const int did_rehash = maybe_rehash_locked(t);
      pthread_mutex_unlock(&g_shadow_table_mu);
      free(obj);
      if (should_log)
        slx_log("shadow: create_err %s A=0x%lx err=%d suppressed=%llu total=%llu",
                kind_name(kind), (unsigned long)guest_key, create_err,
                (unsigned long long)suppressed, (unsigned long long)total);
      if (did_rehash && slx_verbose) slx_log("shadow: rehash %s after create_err", kind_name(kind));
      errno = create_err;
      return 0;
    }
    slot->state = SS_LIVE;
    slot->refcount = 1;
    slot->host_clock = host_clock;
    slot->evictable = evictable_create;
    slot->last_epoch = atomic_load_explicit(&g_shadow_epoch, memory_order_relaxed);
    if (evictable_create) t->evictable_count++;
    if (t->retire_count) t->retire_count--;
    t->live_count++;
    t->creates++;
    const uint32_t fill = t->live_count;
    const int crossed_fill = fill == SHADOW_FILL_LOG;
    pthread_mutex_unlock(&g_shadow_table_mu);
    if (slx_verbose)
      slx_log("shadow: %s A=0x%lx host=0x%lx kind=%d first-use", kind_name(kind),
              (unsigned long)guest_key, (unsigned long)(uintptr_t)obj, arg);
    if (crossed_fill) slx_log("shadow: fill %u/%u", fill, SHADOW_SLOTS);
    return obj;
  }
}

int shadow_release(shadow_kind kind, uintptr_t guest_key, const void* host_object) {
  if (!guest_key || !host_object) return EINVAL;
  shadow_table* t = table_for(kind);
  pthread_mutex_lock(&g_shadow_table_mu);
  int exhausted = 0;
  shadow_slot* s = find_locked(t, guest_key, &exhausted);
  (void)exhausted;
  /* Identity check: only the exact host object handed out for this guest
   * key may drop a reference. A stale/misdirected release (e.g. for a
   * previous generation at a reused guest address) must not decrement the
   * current slot's refcount. */
  if (!s || s->state != SS_LIVE || s->host_object != host_object || !s->refcount) {
    void* slot_host = s ? s->host_object : 0;
    const uint32_t rc = s ? s->refcount : 0;
    const uint32_t state = s ? s->state : SS_EMPTY;
    uint64_t suppressed = 0, total = 0;
    const int should_log = shadow_log_gate(&g_release_mismatch_count, &suppressed, &total);
    pthread_mutex_unlock(&g_shadow_table_mu);
    if (should_log)
      slx_log("shadow: release mismatch %s A=0x%lx host=0x%lx slot=0x%lx refcount=%u state=%u suppressed=%llu total=%llu",
              kind_name(kind), (unsigned long)guest_key,
              (unsigned long)(uintptr_t)host_object, (unsigned long)(uintptr_t)slot_host,
              rc, state, (unsigned long long)suppressed, (unsigned long long)total);
    return ESTALE;
  }
  s->refcount--;
  s->last_epoch = atomic_load_explicit(&g_shadow_epoch, memory_order_relaxed);
  pthread_mutex_unlock(&g_shadow_table_mu);
  return 0;
}

int shadow_destroy(shadow_kind kind, uintptr_t guest_key) {
  if (!guest_key) return EINVAL;
  shadow_table* t = table_for(kind);
  for (;;) {
    pthread_mutex_lock(&g_shadow_table_mu);
    int exhausted = 0;
    shadow_slot* s = find_locked(t, guest_key, &exhausted);
    if (!s) {
      pthread_mutex_unlock(&g_shadow_table_mu);
      /* Destroy of an absent key is a no-op; exhaustion only matters on insert. */
      (void)exhausted;
      return ENOENT;
    }
    if (s->state == SS_EVICTING) { /* idle eviction in flight: wait it out */
      pthread_mutex_unlock(&g_shadow_table_mu);
      sched_yield();
      continue;
    }
    if (s->state == SS_RETIRING || s->refcount > 0) {
      const uint32_t rc = s->refcount;
      t->busy_destroys++;
      uint64_t suppressed = 0, total = 0;
      const int should_log = shadow_log_gate(&g_busy_destroy_count, &suppressed, &total);
      pthread_mutex_unlock(&g_shadow_table_mu);
      if (should_log)
        slx_log("shadow: destroy busy A=0x%lx refcount=%u suppressed=%llu total=%llu",
                (unsigned long)guest_key, rc,
                (unsigned long long)suppressed, (unsigned long long)total);
      return EBUSY;
    }
    void* host = s->host_object;
    const uint8_t was_evictable = s->evictable;
    s->state = SS_RETIRING; /* host destroy runs with the lock released */
    s->evictable = 0;
    if (was_evictable && t->evictable_count) t->evictable_count--;
    if (t->live_count) t->live_count--;
    t->retire_count++;
    pthread_mutex_unlock(&g_shadow_table_mu);

    const int r = host_destroy(kind, host);

    pthread_mutex_lock(&g_shadow_table_mu);
    if (s->state != SS_RETIRING || s->guest_key != guest_key || s->host_object != host) {
      pthread_mutex_unlock(&g_shadow_table_mu);
      return EAGAIN;
    }
    if (r) { /* e.g. locked mutex: host object is still valid, keep the slot */
      s->state = SS_LIVE;
      s->evictable = was_evictable;
      if (was_evictable) t->evictable_count++;
      if (t->retire_count) t->retire_count--;
      t->live_count++;
      pthread_mutex_unlock(&g_shadow_table_mu);
      return r;
    }
    s->state = SS_TOMBSTONE;
    s->guest_key = 0;
    s->host_object = 0;
    s->refcount = 0;
    s->host_clock = 0;
    s->last_epoch = 0;
    s->evictable = 0;
    if (t->retire_count) t->retire_count--;
    if (t->tomb_count < SHADOW_SLOTS) t->tomb_count++;
    t->destroys++;
    const int did_rehash = maybe_rehash_locked(t);
    const uint32_t live = t->live_count;
    pthread_mutex_unlock(&g_shadow_table_mu);
    free(host);
    if (slx_verbose)
      slx_log("shadow: destroy %s A=0x%lx live=%u", kind_name(kind),
              (unsigned long)guest_key, live);
    if (did_rehash && slx_verbose) slx_log("shadow: rehash %s live=%u", kind_name(kind), live);
    return 0;
  }
}

/* Bounded idle eviction of provably reconstructible implicit normal mutexes.
 * Slots are taken from the SHADOW_MUTEX table only; the host destroy runs
 * with the table lock released while the slot stays EVICTING (insert and
 * destroy spin on it). A refused destroy restores the slot LIVE and
 * quarantines it (evictable = 0). */
size_t shadow_evict_idle_mutexes(size_t max_scan, size_t max_evict, uint64_t min_idle_epochs) {
  enum { EVICT_BATCH_MAX = 64 };
  typedef struct {
    uint32_t idx;
    uintptr_t guest_key;
    void* host;
    int rc;
  } evict_cand;
  shadow_table* t = &g_mutex_table;
  evict_cand cand[EVICT_BATCH_MAX];
  const size_t cap = max_evict < EVICT_BATCH_MAX ? max_evict : EVICT_BATCH_MAX;
  /* Clamp to one pass over the table: a larger max_scan would re-walk the
   * same slots under g_shadow_table_mu. */
  if (max_scan > SHADOW_SLOTS) max_scan = SHADOW_SLOTS;
  size_t n = 0;

  pthread_mutex_lock(&g_shadow_table_mu);
  const uint64_t now_epoch = atomic_load_explicit(&g_shadow_epoch, memory_order_relaxed);
  const uint32_t start = t->evict_cursor & SHADOW_MASK;
  size_t scanned = 0;
  while (scanned < max_scan && n < cap) {
    const uint32_t idx = (uint32_t)(((uint64_t)start + scanned) & SHADOW_MASK);
    ++scanned;
    shadow_slot* s = &t->slots[idx];
    if (s->state != SS_LIVE || s->refcount != 0 || !s->evictable) continue;
    if (!(now_epoch >= s->last_epoch) || (now_epoch - s->last_epoch) < min_idle_epochs) continue;
    s->state = SS_EVICTING;
    if (t->live_count) t->live_count--;
    if (t->evictable_count) t->evictable_count--;
    t->retire_count++;
    cand[n].idx = idx;
    cand[n].guest_key = s->guest_key;
    cand[n].host = s->host_object;
    cand[n].rc = -1;
    ++n;
  }
  t->evict_cursor = (uint32_t)(((uint64_t)start + scanned) & SHADOW_MASK);
  pthread_mutex_unlock(&g_shadow_table_mu);

  for (size_t i = 0; i < n; ++i)
    cand[i].rc = pthread_mutex_destroy((pthread_mutex_t*)cand[i].host);

  size_t evicted = 0;
  void* to_free[EVICT_BATCH_MAX];
  size_t n_free = 0;
  pthread_mutex_lock(&g_shadow_table_mu);
  for (size_t i = 0; i < n; ++i) {
    shadow_slot* s = &t->slots[cand[i].idx];
    const int same = s->state == SS_EVICTING && s->guest_key == cand[i].guest_key &&
                     s->host_object == cand[i].host;
    if (!same) {
      if (cand[i].rc != 0) t->evict_fails++;
      else to_free[n_free++] = cand[i].host;
      continue;
    }
    if (cand[i].rc == 0) {
      s->state = SS_TOMBSTONE;
      s->guest_key = 0;
      s->host_object = 0;
      s->refcount = 0;
      s->host_clock = 0;
      s->last_epoch = 0;
      s->evictable = 0;
      if (t->retire_count) t->retire_count--;
      if (t->tomb_count < SHADOW_SLOTS) t->tomb_count++;
      t->evictions++;
      to_free[n_free++] = cand[i].host;
      ++evicted;
    } else {
      s->state = SS_LIVE;
      s->evictable = 0; /* quarantine a host that refused destroy */
      if (t->retire_count) t->retire_count--;
      t->live_count++;
      t->evict_fails++;
    }
  }
  if (t->retire_count == 0 && t->tomb_count >= SHADOW_SLOTS / 4) shadow_rehash_locked(t);
  pthread_mutex_unlock(&g_shadow_table_mu);

  for (size_t i = 0; i < n_free; ++i) free(to_free[i]);
  return evicted;
}

int shadow_cond_get_clock(const void* guest, int* out_host_clock) {
  if (!guest || !out_host_clock) return EINVAL;
  pthread_mutex_lock(&g_shadow_table_mu);
  int exhausted = 0;
  shadow_slot* s = find_locked(&g_cond_table, (uintptr_t)guest, &exhausted);
  (void)exhausted;
  int rc = ENOENT;
  if (s && s->state == SS_LIVE) {
    *out_host_clock = s->host_clock;
    rc = 0;
  }
  pthread_mutex_unlock(&g_shadow_table_mu);
  return rc;
}

/* ---------------------------------------------------- fill diagnostics */
/* Locked: copy the incremental counters of one table (never scans slots). */
static void table_fill_locked(const shadow_table* t, shadow_fill* f) {
  f->slots = SHADOW_SLOTS;
  f->live = t->live_count;
  f->tombstone = t->tomb_count;
  f->retiring = t->retire_count;
  f->empty = SHADOW_SLOTS - (t->live_count + t->tomb_count + t->retire_count);
  f->max_probe_len = t->max_probe_len;
  f->evictable = t->evictable_count;
  f->creates = t->creates;
  f->destroys = t->destroys;
  f->create_errs = t->create_errs;
  f->busy_destroys = t->busy_destroys;
  f->rehashes = t->rehashes;
  f->evictions = t->evictions;
  f->evict_fails = t->evict_fails;
}

void shadow_fill_snapshot(shadow_fill out[3]) {
  if (!out) return;
  pthread_mutex_lock(&g_shadow_table_mu);
  table_fill_locked(&g_mutex_table, &out[0]);
  table_fill_locked(&g_cond_table, &out[1]);
  table_fill_locked(&g_rwlock_table, &out[2]);
  pthread_mutex_unlock(&g_shadow_table_mu);
}

#define SHADOW_SAMPLE_STRIDE (SHADOW_SLOTS / 64u)
#define SHADOW_SAMPLE_MAX 64u

typedef struct {
  uintptr_t guest_key;
  uint32_t refcount;
  uint32_t state;
} shadow_sample;

typedef struct {
  shadow_fill fill;
  uint32_t nsamples;
  shadow_sample sample[SHADOW_SAMPLE_MAX];
} shadow_table_dump;

/* Locked: fill counters plus up to SHADOW_SAMPLE_MAX LIVE entries, one every
 * SHADOW_SAMPLE_STRIDE slots (64 samples across the whole table). */
static void table_dump_locked(const shadow_table* t, shadow_table_dump* d) {
  table_fill_locked(t, &d->fill);
  d->nsamples = 0;
  for (uint32_t i = 0; i < SHADOW_SLOTS && d->nsamples < SHADOW_SAMPLE_MAX; i += SHADOW_SAMPLE_STRIDE) {
    const shadow_slot* s = &t->slots[i];
    if (s->state != SS_LIVE) continue;
    shadow_sample* m = &d->sample[d->nsamples++];
    m->guest_key = s->guest_key;
    m->refcount = s->refcount;
    m->state = s->state;
  }
}

static int write_all(int fd, const char* p, size_t n) {
  while (n) {
    const ssize_t w = write(fd, p, n);
    if (w < 0) {
      if (errno == EINTR) continue;
      return errno ? errno : EIO;
    }
    if (w == 0) return EIO;
    p += w;
    n -= (size_t)w;
  }
  return 0;
}

/* One formatted line per write: bounded, no allocation. */
static int write_line(int fd, const char* fmt, ...) {
  char line[256];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  if (n < 0) return EIO;
  if ((size_t)n >= sizeof line) n = (int)sizeof line - 1; /* truncated, still a line */
  return write_all(fd, line, (size_t)n);
}

int shadow_dump_file(const char* path) {
  if (!path) return EINVAL;
  static const char* const names[3] = {"mutex", "cond", "rwlock"};
  shadow_table_dump d[3];
  pthread_mutex_lock(&g_shadow_table_mu);
  table_dump_locked(&g_mutex_table, &d[0]);
  table_dump_locked(&g_cond_table, &d[1]);
  table_dump_locked(&g_rwlock_table, &d[2]);
  pthread_mutex_unlock(&g_shadow_table_mu);

  const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
  if (fd < 0) return errno ? errno : EIO;
  int error = write_line(fd, "# slx shadow snapshot (mutex cond rwlock)\n");
  for (int i = 0; !error && i < 3; ++i) {
    const shadow_fill* f = &d[i].fill;
    error = write_line(fd,
                       "fill %s live=%u tomb=%u retire=%u empty=%u slots=%u evictable=%u "
                       "evictions=%llu evict_fails=%llu\n",
                       names[i], f->live, f->tombstone, f->retiring, f->empty, f->slots,
                       f->evictable, (unsigned long long)f->evictions,
                       (unsigned long long)f->evict_fails);
    for (uint32_t k = 0; !error && k < d[i].nsamples; ++k)
      error = write_line(fd, "sample %s guest=0x%lx refcount=%u state=%u\n", names[i],
                         (unsigned long)d[i].sample[k].guest_key, d[i].sample[k].refcount,
                         d[i].sample[k].state);
  }
  if (close(fd) != 0 && !error) error = errno ? errno : EIO;
  return error;
}

/* On-demand snapshot flag: slx.c's file poller sets it, the snapshot worker
 * consumes it. Atomic; no signal involvement (the guest owns signal
 * handlers, so a signal-triggered dump could be replaced or lost). */
static atomic_int g_dump_requested;
void shadow_request_dump(void) { atomic_store(&g_dump_requested, 1); }
int shadow_take_dump_request(void) { return atomic_exchange(&g_dump_requested, 0) != 0; }
