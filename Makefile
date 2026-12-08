# slx on FreeBSD (the VM). The PS5 build will use the payload SDK instead.
# fake_pulse.c (src/fakepulse) is built in: dlopen("libpulse.so.0") resolves to it.
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter
PULSE ?= ../../src/fakepulse/fake_pulse.c
SRC = slx.c shims.c shims_core.c shims_sys.c shims_dl.c tramp.S ctx.S
slx: $(SRC) slx.h shims.h $(PULSE)
	$(CC) $(CFLAGS) -I. -Iinclude -DSLX_BUILTIN -o $@ $(SRC) $(PULSE) -Wl,-E -lpthread -lm
clean:
	rm -f slx
