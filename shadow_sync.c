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
 * turns LIVE or TOMBSTONE. Host objects are fully initialised before
 * their slot is marked LIVE.
 *
 * Tables are fixed SHADOW_SLOTS-slot open-addressed (linear probing) hashes.
 * Tombstones keep probe chains intact after destroy; inserts reuse the
 * first tombstone seen once the key is known absent. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "shadow_sync.h"
#include "shims.h"
#include "slx.h"

#define SHADOW_SLOTS 8192u
#define SHADOW_MASK (SHADOW_SLOTS - 1u)
#define SHADOW_FILL_LOG 6144u /* 75% */

enum { SS_EMPTY = 0, SS_LIVE = 1, SS_TOMBSTONE = 2, SS_RETIRING = 3 };

typedef struct {
  uintptr_t guest_key;
  uint32_t refcount;
  uint32_t state;
  void* host_object;
} shadow_slot;

typedef struct {
  shadow_slot slots[SHADOW_SLOTS];
  uint32_t live_count;
} shadow_table;

static shadow_table g_mutex_table;
static shadow_table g_cond_table;
static shadow_table g_rwlock_table;
static pthread_mutex_t g_shadow_table_mu = PTHREAD_MUTEX_INITIALIZER;

/* Rate-limited diagnostic logs (busy destroy, release mismatch): log the
 * first event, then every SHADOW_LOG_EVERY-th, reporting how many were
 * suppressed since the previous log line. Counters are per reason and are
 * only touched with g_shadow_table_mu held (shadow_log_gate requires it). */
#define SHADOW_LOG_EVERY 64u
static uint64_t g_busy_destroy_count;
static uint64_t g_release_mismatch_count; /* wraps at UINT64_MAX; accepted for process lifetime (log cadence only) */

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

/* Locked: exact slot for key in LIVE/RETIRING, else NULL. *exhausted is set
 * when every probe was occupied (full table, key absent). */
static shadow_slot* find_locked(shadow_table* t, uintptr_t key, int* exhausted) {
  const size_t start = hash_key(key);
  *exhausted = 0;
  for (uint32_t p = 0; p < SHADOW_SLOTS; ++p) {
    shadow_slot* s = &t->slots[(start + p) & SHADOW_MASK];
    if (s->state == SS_EMPTY) return 0;
    if ((s->state == SS_LIVE || s->state == SS_RETIRING) && s->guest_key == key) return s;
  }
  *exhausted = 1;
  return 0;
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
static int host_create(shadow_kind kind, void* host, int arg) {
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
    pthread_condattr_setclock(&a, arg >= 0 ? arg : CLOCK_REALTIME);
    r = pthread_cond_init((pthread_cond_t*)host, &a);
    pthread_condattr_destroy(&a);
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
  for (;;) {
    pthread_mutex_lock(&g_shadow_table_mu);
    int exhausted = 0;
    shadow_slot* s = find_locked(t, guest_key, &exhausted);
    if (s && s->state == SS_LIVE) {
      s->refcount++;
      void* host = s->host_object;
      pthread_mutex_unlock(&g_shadow_table_mu);
      free(obj);
      return host;
    }
    if (s && s->state == SS_RETIRING) { /* creation/destruction in flight */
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
      if (c->state == SS_EMPTY) { if (!slot) slot = c; break; }
      if (c->state == SS_TOMBSTONE && !slot) slot = c;
    }
    if (!slot) {
      pthread_mutex_unlock(&g_shadow_table_mu);
      slx_log("shadow: probe exhausted for A=0x%lx", (unsigned long)guest_key);
      free(obj);
      errno = ENOSPC;
      return 0;
    }
    slot->guest_key = guest_key;
    slot->refcount = 0;
    slot->host_object = obj;
    slot->state = SS_RETIRING;
    pthread_mutex_unlock(&g_shadow_table_mu);

    /* Create the host object with the table lock released. */
    int arg = 0, create_err = 0;
    if (kind == SHADOW_MUTEX) {
      arg = mutex_kind_from_guest(guest_key, guest_bytes);
      if (arg < 0) create_err = errno ? errno : ENOTSUP;
    } else if (kind == SHADOW_COND) {
      arg = cond_clock_from_guest(guest_bytes);
    }
    if (!create_err) create_err = host_create(kind, obj, arg);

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
      pthread_mutex_unlock(&g_shadow_table_mu);
      free(obj);
      slx_log("shadow: create_err %s A=0x%lx err=%d", kind_name(kind),
              (unsigned long)guest_key, create_err);
      errno = create_err;
      return 0;
    }
    slot->state = SS_LIVE;
    slot->refcount = 1;
    t->live_count++;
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
  pthread_mutex_unlock(&g_shadow_table_mu);
  return 0;
}

int shadow_destroy(shadow_kind kind, uintptr_t guest_key) {
  if (!guest_key) return EINVAL;
  shadow_table* t = table_for(kind);
  pthread_mutex_lock(&g_shadow_table_mu);
  int exhausted = 0;
  shadow_slot* s = find_locked(t, guest_key, &exhausted);
  if (!s) {
    pthread_mutex_unlock(&g_shadow_table_mu);
    /* Destroy of an absent key is a no-op; exhaustion only matters on insert. */
    (void)exhausted;
    return ENOENT;
  }
  if (s->state == SS_RETIRING || s->refcount > 0) {
    const uint32_t rc = s->refcount;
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
  s->state = SS_RETIRING; /* host destroy runs with the lock released */
  pthread_mutex_unlock(&g_shadow_table_mu);

  const int r = host_destroy(kind, host);

  pthread_mutex_lock(&g_shadow_table_mu);
  if (s->state != SS_RETIRING || s->guest_key != guest_key || s->host_object != host) {
    pthread_mutex_unlock(&g_shadow_table_mu);
    return EAGAIN;
  }
  if (r) { /* e.g. locked mutex: host object is still valid, keep the slot */
    s->state = SS_LIVE;
    pthread_mutex_unlock(&g_shadow_table_mu);
    return r;
  }
  s->state = SS_TOMBSTONE;
  s->guest_key = 0;
  s->host_object = 0;
  s->refcount = 0;
  if (t->live_count) t->live_count--;
  const uint32_t live = t->live_count;
  pthread_mutex_unlock(&g_shadow_table_mu);
  free(host);
  if (slx_verbose)
    slx_log("shadow: destroy %s A=0x%lx live=%u", kind_name(kind),
            (unsigned long)guest_key, live);
  return 0;
}
