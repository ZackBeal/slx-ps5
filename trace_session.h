// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
#include <stdint.h>
typedef struct trace_thread trace_thread;
/* Configuration is normal-context only. First successful fd is retained until
 * process exit. NULL dumps and disables; subsequent non-NULL calls return
 * EALREADY rather than replacing an fd a signal handler might be using. */
int trace_session_open(const char* path);
trace_thread* trace_session_register(void);
void trace_session_retire(trace_thread*);
void trace_session_enter(trace_thread*, uint64_t id, uint64_t depth, uint64_t caller);
void trace_session_return(trace_thread*, uint64_t depth, uint64_t value, int error);
/* Diagnostic ARG event (kind SLX_TRACE_KIND_ARG = 3) for the current thread:
 * argv0 (e.g. a mutex about to be locked) recorded BEFORE the host call, with
 * guest_ra (the side-stack return address) carried in the ring slot's error
 * field and dumped as guest_ra=. Uses the current slx TCB's trace slot and
 * depth; no-op when tracing is off or there is no current guest thread.
 * Lock-free like enter/return, so the ring survives to the crash dump. */
void trace_session_arg(uint16_t import_idx, uintptr_t argv0, uintptr_t guest_ra);
/* Current thread's trace slot (its active[] holds the import index per
 * side-stack slot), and that slot's import index (UINT64_MAX when absent). */
trace_thread* trace_session_active(void);
uint64_t trace_session_active_import(const trace_thread*, unsigned slot);
/* Signal-safe after host TLS is restored. Returns error number; preserves
 * errno. Concurrent dumps fail without waiting. No TCB pointers are read. */
int trace_session_dump(void);
int trace_session_crash(int signal_number, uintptr_t fault_address, uintptr_t context);
/* Normal-context startup dictionary, before guest threads are launched. */
int trace_session_names(const char* const* names, unsigned count);
