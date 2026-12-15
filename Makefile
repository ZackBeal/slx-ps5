# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 ZackBeal
# slx on FreeBSD (the VM). The PS5 build will use the payload SDK instead.
# fake_pulse.c (fakepulse/) is built in: dlopen("libpulse.so.0") resolves to it.
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter
SLX_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo unknown)
PULSE ?= fakepulse/fake_pulse.c
SRC = slx.c call_hooks.c trace_ring.c trace_session.c shims.c shims_core.c shims_sys.c shims_dl.c shadow_sync.c tramp.S ctx.S
TESTBIN = tests/fakepulse/flush_test tests/fakepulse/teardown_test tests/fakepulse/reconnect_test tests/trace_test tests/shadow_sync_test tests/crash_ctx_test tests/crash_ctx_ps5_test
slx: $(SRC) crash_ctx.h slx.h slx_limits.h shadow_sync.h trace_ring.h trace_session.h shims.h $(PULSE)
	$(CC) $(CFLAGS) -I. -Iinclude -DSLX_BUILTIN -DSLX_VERSION="\"$(SLX_VERSION)\"" -o $@ $(SRC) $(PULSE) -Wl,-E -lpthread -lm
tests/fakepulse/flush_test: tests/fakepulse/flush_test.c $(PULSE)
	$(CC) $(CFLAGS) -o $@ tests/fakepulse/flush_test.c $(PULSE) -lpthread -lm
tests/fakepulse/teardown_test: tests/fakepulse/teardown_test.c $(PULSE)
	$(CC) $(CFLAGS) -o $@ tests/fakepulse/teardown_test.c $(PULSE) -lpthread -lm
tests/fakepulse/reconnect_test: tests/fakepulse/reconnect_test.c $(PULSE)
	$(CC) $(CFLAGS) -o $@ tests/fakepulse/reconnect_test.c $(PULSE) -lpthread -lm
tests/trace_test: tests/trace_test.c call_hooks.c slx.h slx_limits.h trace_ring.c trace_ring.h trace_session.c trace_session.h
	$(CC) $(CFLAGS) -I. -o $@ tests/trace_test.c call_hooks.c trace_ring.c trace_session.c -lpthread -Wl,--wrap=write
tests/shadow_sync_test: tests/shadow_sync_test.c shims.c shims_core.c shadow_sync.c shadow_sync.h slx.h slx_limits.h shims.h trace_session.h
	$(CC) $(CFLAGS) -I. -o $@ tests/shadow_sync_test.c shims.c shims_core.c shadow_sync.c -lpthread -lm
tests/crash_ctx_test: tests/crash_ctx_test.c crash_ctx.h
	$(CC) $(CFLAGS) -I. -o $@ tests/crash_ctx_test.c
tests/crash_ctx_ps5_test: tests/crash_ctx_test.c crash_ctx.h
	$(CC) $(CFLAGS) -I. -DSLX_PS5 -o $@ tests/crash_ctx_test.c
test: $(TESTBIN)
	./tests/fakepulse/flush_test
	./tests/fakepulse/teardown_test
	./tests/fakepulse/reconnect_test
	./tests/trace_test
	./tests/shadow_sync_test
	./tests/crash_ctx_test
	./tests/crash_ctx_ps5_test
clean:
	rm -f slx $(TESTBIN)
.PHONY: test clean
