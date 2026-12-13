# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 ZackBeal
# slx on FreeBSD (the VM). The PS5 build will use the payload SDK instead.
# fake_pulse.c (fakepulse/) is built in: dlopen("libpulse.so.0") resolves to it.
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter
SLX_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo unknown)
PULSE ?= fakepulse/fake_pulse.c
SRC = slx.c shims.c shims_core.c shims_sys.c shims_dl.c tramp.S ctx.S
TESTBIN = tests/fakepulse/flush_test tests/fakepulse/teardown_test tests/trace_test
slx: $(SRC) slx.h shims.h $(PULSE)
	$(CC) $(CFLAGS) -I. -Iinclude -DSLX_BUILTIN -DSLX_VERSION="\"$(SLX_VERSION)\"" -o $@ $(SRC) $(PULSE) -Wl,-E -lpthread -lm
tests/fakepulse/flush_test: tests/fakepulse/flush_test.c $(PULSE)
	$(CC) $(CFLAGS) -o $@ tests/fakepulse/flush_test.c $(PULSE) -lpthread -lm
tests/fakepulse/teardown_test: tests/fakepulse/teardown_test.c $(PULSE)
	$(CC) $(CFLAGS) -o $@ tests/fakepulse/teardown_test.c $(PULSE) -lpthread -lm
tests/trace_test: tests/trace_test.c
	$(CC) $(CFLAGS) -o $@ tests/trace_test.c -lpthread
test: $(TESTBIN)
	./tests/fakepulse/flush_test
	./tests/fakepulse/teardown_test
	./tests/trace_test
clean:
	rm -f slx $(TESTBIN)
.PHONY: test clean
