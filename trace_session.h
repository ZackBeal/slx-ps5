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
/* Signal-safe after host TLS is restored. Returns error number; preserves
 * errno. Concurrent dumps fail without waiting. No TCB pointers are read. */
int trace_session_dump(void);
int trace_session_crash(int signal_number, uintptr_t fault_address, uintptr_t context);
/* Normal-context startup dictionary, before guest threads are launched. */
int trace_session_names(const char* const* names, unsigned count);
