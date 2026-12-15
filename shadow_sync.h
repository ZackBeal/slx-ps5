// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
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
 * References: shadow_get/shadow_get_or_insert return the host object with
 * its refcount bumped; the caller must shadow_release it when done with
 * the host call, passing the exact host-object pointer returned.
 * shadow_release verifies that pointer against the slot for the guest key
 * before decrementing: on mismatch (absent/not-live slot, foreign host
 * pointer, or no reference held) it returns ESTALE without decrementing
 * (rate-limited log) and EINVAL for a NULL key/pointer. shadow_destroy
 * fails EBUSY while any reference is held.
 * On failure shadow_get_or_insert returns NULL with errno set. */
typedef enum { SHADOW_MUTEX, SHADOW_COND, SHADOW_RWLOCK } shadow_kind;

extern int slx_shadow_sync_enabled; /* slx.c: 1 by default; SLX_SHADOW_SYNC=0 disables it */

void* shadow_get(shadow_kind kind, uintptr_t guest_key);
void* shadow_get_or_insert(shadow_kind kind, uintptr_t guest_key, const void* guest_bytes);
int shadow_release(shadow_kind kind, uintptr_t guest_key, const void* host_object);
int shadow_destroy(shadow_kind kind, uintptr_t guest_key); /* EBUSY/ENOENT/ENOSPC */
