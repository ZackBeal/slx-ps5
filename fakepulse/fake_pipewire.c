// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* fake libpipewire-0.3.so.0: reports PipeWire as unavailable so a client that
 * prefers PipeWire takes its PulseAudio path (our fake_pulse.c). Every entry point
 * a client may resolve exists; constructors return NULL, everything else fails. */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#define API __attribute__((visibility("default")))
static void lg(const char* f) { if (getenv("SR_PULSE_LOG")) fprintf(stderr, "[fakepipewire] %s\n", f); }
API void pw_init(int* argc, char*** argv) { (void)argc, (void)argv; lg("pw_init"); }
API void pw_deinit(void) {}
API const char* pw_get_library_version(void) { lg("pw_get_library_version"); return "0.3.0"; }
#define NULLFN(name) API void* name(void) { lg(#name " -> NULL"); return NULL; }
#define FAILFN(name) API int name(void) { lg(#name " -> -1"); return -1; }
#define VOIDFN(name) API void name(void) {}
NULLFN(pw_main_loop_new) NULLFN(pw_thread_loop_new) NULLFN(pw_context_new) NULLFN(pw_context_connect)
NULLFN(pw_properties_new) NULLFN(pw_stream_new_simple) NULLFN(pw_main_loop_get_loop) NULLFN(pw_thread_loop_get_loop)
NULLFN(pw_stream_dequeue_buffer)
FAILFN(pw_stream_connect) FAILFN(pw_stream_queue_buffer) FAILFN(pw_stream_set_active) FAILFN(pw_stream_set_control)
FAILFN(pw_stream_flush) FAILFN(pw_main_loop_run) FAILFN(pw_main_loop_quit) FAILFN(pw_thread_loop_start)
FAILFN(pw_core_disconnect) FAILFN(pw_stream_get_state)
VOIDFN(pw_context_destroy) VOIDFN(pw_main_loop_destroy) VOIDFN(pw_stream_destroy) VOIDFN(pw_thread_loop_destroy)
VOIDFN(pw_thread_loop_lock) VOIDFN(pw_thread_loop_unlock) VOIDFN(pw_thread_loop_stop) VOIDFN(pw_proxy_destroy)
VOIDFN(pw_proxy_add_object_listener)
