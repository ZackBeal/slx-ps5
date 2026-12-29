// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
#include <stddef.h>
#include <stdint.h>

/* Shadow host objects for guest pthread sync objects (enabled by default;
 * opt out with SLX_SHADOW_SYNC=0). The guest object keeps its glibc bytes;
 * every operation is redirected to a host object keyed by the guest address.
 *
 * guest_bytes for shadow_get_or_insert (first-use creation only):
 *  - SHADOW_MUTEX: 40 readable bytes of the guest pthread_mutex_t. The
 *    __kind field at offset 16 selects the host type (see shadow_sync.c).
 *    Explicit pthread_mutex_init callers pass a synthetic buffer with the
 *    Linux kind at offset 16.
 *  - SHADOW_COND: 48 readable bytes of the guest pthread_cond_t. The clock
 *    tag written by s_pthread_cond_init at offset 40 ({0x51c0, linux_clock})
 *    selects the host cond clock; anything else is CLOCK_REALTIME.
 *    Explicit pthread_cond_init callers pass a synthetic tagged buffer.
 *  - SHADOW_RWLOCK: ignored (pass the guest pointer or NULL).
 * NULL guest_bytes means defaults for every kind.
 *
 * Provenance-safe idle eviction: only implicit normal mutexes created from
 * all-zero guest bytes where guest_bytes == (const void*)guest_key are
 * marked evictable. Those bytes are exactly PTHREAD_MUTEX_INITIALIZER /
 * std::mutex and reconstruct cleanly on the next lock. Explicit
 * pthread_mutex_init synthetic buffers, recursive/errorcheck/adaptive,
 * robust/pshared and unknown layouts are never evicted. Eviction never
 * inspects guest memory; it only uses slot metadata and a monotonic epoch.
 *
 * References: shadow_get/shadow_get_or_insert return the host object with
 * its refcount bumped; the caller must shadow_release it when done with
 * the host call, passing the exact host-object pointer returned.
 * shadow_release verifies that pointer against the slot for the guest key
 * before decrementing: on mismatch (absent/not-live slot, foreign host
 * pointer, or no reference held) it returns ESTALE without decrementing
 * (rate-limited log) and EINVAL for a NULL key/pointer. shadow_destroy
 * fails EBUSY while any reference is held or a slot is RETIRING, and spins
 * on an SS_EVICTING slot until idle eviction resolves.
 * On failure shadow_get_or_insert returns NULL with errno set.
 * shadow_cond_get_clock returns 0 and stores the host clock id of an
 * existing LIVE shadow cond in *out_host_clock; ENOENT if none is live. */
typedef enum { SHADOW_MUTEX, SHADOW_COND, SHADOW_RWLOCK } shadow_kind;

extern int slx_shadow_sync_enabled; /* slx.c: 1 by default; SLX_SHADOW_SYNC=0 disables it */

void* shadow_get(shadow_kind kind, uintptr_t guest_key);
void* shadow_get_or_insert(shadow_kind kind, uintptr_t guest_key, const void* guest_bytes);
int shadow_release(shadow_kind kind, uintptr_t guest_key, const void* host_object);
int shadow_destroy(shadow_kind kind, uintptr_t guest_key); /* EBUSY/ENOENT/ENOSPC */
int shadow_cond_get_clock(const void* guest, int* out_host_clock);

/* Monotonic shadow-table epoch (starts at 1). Callers advance it (e.g. from
 * a periodic monitor tick) so idle eviction can age live slots without any
 * clock_gettime on mutex lock/unlock paths. Returns the new epoch. */
uint64_t shadow_advance_epoch(void);

/* Bounded idle eviction of provably reconstructible implicit normal mutexes:
 * scans at most max_scan slots from a rotating cursor, evicts at most
 * min(max_evict, 64) LIVE unreferenced evictable SHADOW_MUTEX slots whose
 * last_epoch is at least min_idle_epochs old. Returns the number evicted. */
size_t shadow_evict_idle_mutexes(size_t max_scan, size_t max_evict, uint64_t min_idle_epochs);

/* ---- fill diagnostics ----
 * Tables are fixed-size. LIVE fill is bounded by idle eviction of provably
 * reconstructible implicit normal mutexes plus in-place rehash compaction
 * of tombstones; non-evictable kinds still only grow until a probe exhausts
 * the table. A full probe aborts the guest with ENOSPC. These helpers let
 * slx.c log the fill, take an on-demand snapshot and restart before that
 * happens. All counters are maintained incrementally in O(1) under
 * g_shadow_table_mu, so taking a snapshot never scans the tables;
 * formatting and file I/O happen outside the lock. */
typedef struct {
  uint32_t slots;         /* fixed table size (SHADOW_SLOTS) */
  uint32_t live;          /* SS_LIVE slots */
  uint32_t tombstone;     /* SS_TOMBSTONE slots */
  uint32_t retiring;      /* SS_RETIRING slots (host call in flight) */
  uint32_t empty;         /* SS_EMPTY slots */
  uint32_t max_probe_len; /* longest probe chain seen */
  uint32_t evictable;     /* LIVE evictable SHADOW_MUTEX slots */
  uint64_t creates;       /* successful host object creations */
  uint64_t destroys;      /* successful host object destroys */
  uint64_t create_errs;   /* failed host object creations */
  uint64_t busy_destroys; /* destroy refused with EBUSY */
  uint64_t rehashes;      /* tombstone compaction passes */
  uint64_t evictions;     /* idle mutex slots evicted to tombstones */
  uint64_t evict_fails;   /* idle eviction refuses (quarantined LIVE) */
} shadow_fill;

void shadow_fill_snapshot(shadow_fill out[3]); /* mutex, cond, rwlock order */

/* Bounded snapshot: a header line, then per table its fill counters and up to
 * 64 LIVE samples (guest_key, refcount, state) taken every
 * SHADOW_SLOTS/64 slots. Creates/truncates path (O_NOFOLLOW). Returns 0,
 * or an errno value. */
int shadow_dump_file(const char* path);

/* On-demand snapshot request flag: any thread may set it (slx.c sets it when
 * the trigger file appears), the snapshot worker consumes it. Atomic. */
void shadow_request_dump(void);
int shadow_take_dump_request(void); /* 1 once after a request, then 0 */
