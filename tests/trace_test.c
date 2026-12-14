// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Links production recorder and session hooks. The PS5 signal-entry/FS
 * restoration path is platform-specific and is NOT exercised by this test. */
#define _POSIX_C_SOURCE 200809L
#undef NDEBUG
#include "trace_ring.h"
#include "trace_session.h"
#include "slx.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static trace_ring ring;
static _Atomic int done;
static _Thread_local slx_tcb tcb;
const char* slx_import_name[SLX_MAX_IMPORTS];
slx_tcb* slx_cur(void) { return &tcb; }
/* Strong overrides for trace_ring.c's weak 0 fallbacks: a fake guest range
 * so dumps annotate in-range values with (soloist+offset). */
uintptr_t slx_guest_base(void) { return 0x100000000ULL; }
size_t slx_guest_size(void) { return 0x2000000; }
/* Deliberately distinct host/guest values test that real hooks use the
 * conversion result, not the input. Platform conversion tables are separate. */
int slx_errno_to_host(int e) { return e + 100; }
int slx_errno_to_linux(int e) { return e - 100; }
void slx_log(const char* fmt, ...) { (void)fmt; errno = EIO; }

static int write_mode, write_calls;
static int nested_dump_error;
ssize_t __real_write(int, const void*, size_t);
ssize_t __wrap_write(int fd, const void* data, size_t len) {
  ++write_calls;
  if (write_mode == 4) {
    write_mode = 0;
    nested_dump_error = trace_session_dump();
  }
  if (write_mode == 5) {
    write_mode = 0;
    nested_dump_error = trace_session_crash(SIGABRT, 999, 888);
  }
  if (write_mode == 1 || (write_mode == 2 && write_calls % 3 == 1)) {
    errno = EINTR;
    return -1;
  }
  if (write_mode == 3) return 0;
  if (write_mode == 2 && len > 3) len = 3;
  return __real_write(fd, data, len);
}
static void* writer(void* unused) {
  (void)unused;
  for (uint64_t i = 1; i < 100000; ++i)
    trace_ring_record(&ring, TRACE_RETURN, i, i + 1, i + 2, 7);
  atomic_store(&done, 1);
  return NULL;
}
static void ring_tests(void) {
  trace_ring_init(&ring);
  trace_event event;
  assert(!trace_ring_snapshot(&ring, 1, &event));
  errno = EDOM;
  for (unsigned i = 1; i <= 600; ++i)
    assert(trace_ring_record(&ring, TRACE_ENTRY, i, 1, 0, 0));
  assert(errno == EDOM);
  assert(!trace_ring_snapshot(&ring, 344, &event));
  for (unsigned i = 345; i <= 600; ++i) {
    assert(trace_ring_snapshot(&ring, i, &event));
    assert(event.sequence == i && event.import_id == i);
  }
  /* An interrupted writer must neither block a snapshot nor let a nested
   * writer overwrite its slot. Simulate the published interruption state. */
  atomic_store(&ring.busy, 1);
  atomic_store(&ring.slots[600 % TRACE_RING_CAPACITY].version, 1201);
  assert(!trace_ring_record(&ring, TRACE_ENTRY, 999, 1, 0, 0));
  assert(atomic_load(&ring.dropped) == 1);
  assert(!trace_ring_snapshot(&ring, 601, &event));
  assert(trace_ring_snapshot(&ring, 600, &event));
  int full = open("/dev/full", O_WRONLY);
  assert(full >= 0);
  errno = EDOM;
  assert(trace_ring_dump(&ring, full, 1) == ENOSPC);
  assert(errno == EDOM);
  close(full);
  int null = open("/dev/null", O_WRONLY);
  assert(null >= 0);
  write_mode = 1;
  write_calls = 0;
  assert(trace_ring_dump(&ring, null, 1) == EINTR);
  assert(write_calls == 17 && errno == EDOM);
  write_mode = 2;
  write_calls = 0;
  assert(!trace_ring_dump(&ring, null, 1));
  write_mode = 3;
  assert(trace_ring_dump(&ring, null, 1) == EIO);
  write_mode = 0;
  close(null);

  trace_ring_init(&ring);
  pthread_t thread;
  assert(!pthread_create(&thread, NULL, writer, NULL));
  while (!atomic_load(&done)) {
    uint64_t head = atomic_load(&ring.head);
    for (uint64_t n = head > 255 ? head - 255 : 1; n <= head; ++n)
      if (trace_ring_snapshot(&ring, n, &event)) {
        assert(event.depth == event.import_id + 1);
        assert(event.value == event.import_id + 2);
        assert(event.kind == TRACE_RETURN && event.error == 7);
      }
  }
  assert(!pthread_join(thread, NULL));
  assert(trace_ring_snapshot(&ring, 99999, &event));
  assert(event.import_id == 99999 && event.sequence == 99999);
}
static void fatal(int sig) {
  if (trace_session_crash(sig, 1234, 5678)) _exit(90);
  signal(sig, SIG_DFL);
  raise(sig);
}
static void session_child(const char* path) {
  assert(!trace_session_open(path));
  const char* names[] = {"outer", "inner", "fatal"};
  assert(!trace_session_names(names, 3));
  trace_thread* t = trace_session_register();
  assert(t);
  tcb.trace = t;
  tcb.idx = 0; tcb.depth = 1; tcb.guest_errno = 7;
  tcb.side[0] = 123456;
  int writes_before = write_calls;
  slx_pre_call();
  assert(errno == 107);
  tcb.idx = 1; tcb.depth = 2;
  slx_pre_call();
  errno = 122;
  assert(slx_post_call(42) == &tcb);
  assert(tcb.guest_errno == 22 && errno == 122);
  tcb.depth = 1; /* idx deliberately stale from the nested import */
  errno = 100;
  slx_post_call(43);
  assert(tcb.guest_errno == 0 && errno == 100);
  /* ARG (kind 3, seq 5): argv0 + guest RA inside the fake guest range. */
  trace_session_arg(1, (uintptr_t)0x100001234ULL, (uintptr_t)0x100002a00ULL);
  assert(write_calls == writes_before); /* no writes from actual call hooks */
  write_mode = 4;
  assert(!trace_session_dump());
  assert(nested_dump_error == EBUSY);
  write_mode = 5;
  assert(!trace_session_dump());
  assert(!nested_dump_error);
  /* Retirement keeps records alive. Exhaustion must be visible. */
  for (unsigned i = 0; i < 130; ++i) trace_session_retire(trace_session_register());
  assert(!trace_session_register());
  trace_session_enter(t, 2, 1, 654321);
  trace_session_retire(t); /* dump still owns valid storage after retirement */
  assert(trace_session_open(path) == EALREADY); /* no truncation */
  assert(!trace_session_open(NULL));
  trace_session_enter(t, 999, 1, 0); /* disabled recording */
  struct sigaction sa = {0};
  sa.sa_handler = fatal;
  sigemptyset(&sa.sa_mask);
  assert(!sigaction(SIGABRT, &sa, NULL));
  raise(SIGABRT);
  _exit(91);
}
int main(void) {
  tcb.guest_errno = 5;
  slx_pre_call(); /* disabled trace still translates correctly */
  assert(errno == 105);
  errno = 109;
  slx_post_call(0);
  assert(tcb.guest_errno == 9 && errno == 109);
  slx_slow_ns = 1;
  tcb.call_start_ns = 1;
  slx_post_call(0); /* logging can modify errno; hook must restore it */
  assert(errno == 109 && tcb.guest_errno == 9);
  slx_slow_ns = -1;
  assert(!trace_session_dump());
  assert(trace_session_open("/dev/null/trace") == ENOTDIR);
  assert(errno == 109);
  ring_tests();
  char path[] = "/tmp/slx-trace-test-XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0);
  pid_t pid = fork();
  assert(pid >= 0);
  if (!pid) session_child(path);
  int status;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
  char output[32768];
  ssize_t n = read(fd, output, sizeof output - 1);
  assert(n > 0);
  output[n] = 0;
  assert(strstr(output, "IMPORT 0 outer\n"));
  assert(strstr(output, "CRASH signal="));
  assert(strstr(output, " fault_address=1234 context=5678\n"));
  assert(strstr(output, "thread_pool_exhausted"));
  assert(strstr(output, "seq=3 kind=2 import=1 depth=2 value=0x2a"));
  assert(strstr(output, "seq=1 kind=1 import=0 depth=1 value=0x1e240"));
  assert(strstr(output, "seq=4 kind=2 import=0 depth=1 value=0x2b"));
  assert(strstr(output, "seq=5 kind=3 import=1 depth=1 value=0x100001234 (soloist+0x1234) guest_ra=0x100002a00 (soloist+0x2a00)"));
  assert(strstr(output, "seq=6 kind=1 import=2 depth=1"));
  assert(!strstr(output, "import=999 "));
  close(fd);
  unlink(path);
  char emergency[128];
  snprintf(emergency, sizeof emergency, "%s.emergency", path);
  fd = open(emergency, O_RDONLY);
  assert(fd >= 0);
  n = read(fd, output, sizeof output - 1);
  assert(n > 0);
  output[n] = 0;
  assert(strstr(output, " fault_address=999 context=888\n"));
  assert(strstr(output, "seq=4 kind=2 import=0 depth=1 value=0x2b"));
  close(fd);
  unlink(emergency);
  puts("production trace recorder/session tests passed");
}
