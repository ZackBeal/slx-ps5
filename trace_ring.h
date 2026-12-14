// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>

#define TRACE_RING_CAPACITY 256
enum { TRACE_ENTRY = 1, TRACE_RETURN = 2, SLX_TRACE_KIND_ARG = 3 };
typedef struct {
  _Atomic uint64_t version, sequence, value, import_id, depth, kind, error;
} trace_slot;
typedef struct {
  _Atomic unsigned busy;
  _Atomic uint64_t head, dropped;
  trace_slot slots[TRACE_RING_CAPACITY];
} trace_ring;
typedef struct {
  uint64_t sequence, value, import_id, depth, kind, error;
} trace_event;

/* Initialize before publication. Storage must outlive every reader. No reuse
 * or reset while recording/dumping. Recording never waits, allocates or does
 * I/O; interrupted/reentrant writers drop instead of touching the active slot.
 * Payload fields are atomic: sequence validation alone cannot cure C races.
 * Version wrap is unsupported (2^63 events). */
void trace_ring_init(trace_ring*);
/* error is int64_t (still sign-extended into the slot) so an ARG event can
 * carry a full 64-bit guest return address in the otherwise unused field. */
int trace_ring_record(trace_ring*, unsigned kind, uint64_t id, uint64_t depth,
                      uint64_t value, int64_t error);
int trace_ring_snapshot(const trace_ring*, uint64_t sequence, trace_event*);
/* Caller serializes dumps to an fd and keeps it open. Returns an error NUMBER,
 * zero on success, always preserves errno. Writes are not durable-storage
 * guarantees. No stdio, allocation or shared formatting buffer. */
int trace_ring_dump(const trace_ring*, int fd, uint64_t thread_id);
int trace_ring_crash_header(int fd, int signal_number, uintptr_t fault_address,
                            uintptr_t context);
int trace_write_bytes(int fd, const char* bytes, size_t length);
