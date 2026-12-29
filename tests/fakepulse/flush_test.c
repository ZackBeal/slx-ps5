// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Fake libpulse -> radio framing: pa_stream_flush (Soloist on a skip / seek) reaches the radio as
 * a FLUSH frame (type 4) right before the next audio, never in the middle of a PCM frame; the
 * reused output buffer grows for a big write; a failed/partial AUDIO_SIGNAL (type 6) write closes
 * the connection so the framing stream is never corrupted. Part of ctest when the PulseAudio
 * headers are installed; under ASan:
 *   cc -fsanitize=address,undefined -g tests/fakepulse/flush_test.c src/fakepulse/fake_pulse.c -lpthread -lm
 *   ASAN_OPTIONS=detect_leaks=0 ./a.out
 * (leak reports are expected: pa_threaded_mainloop_free keeps the loop on purpose, see there) */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pulse/context.h>
#include <pulse/introspect.h>
#include <pulse/stream.h>
#include <pulse/subscribe.h>
#include <pulse/thread-mainloop.h>
#include <pulse/volume.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* Interpose send() so the test can inject a short AUDIO_SIGNAL (type 6) write:
 * phase 1 delivers only the 4-byte frame header prefix, phase 2 fails the
 * retry. A broken client would then keep writing PCM on the same connection
 * and corrupt the framing stream; the fixed client closes the socket. */
static int g_fail_signal_phase;
static int g_signal_short_hit;
static int g_signal_fail_hit;

ssize_t send(int fd, const void* buf, size_t len, int flags) {
  if (g_fail_signal_phase == 1 && len == 9 && buf && ((const uint8_t*)buf)[0] == 6) {
    g_signal_short_hit = 1;
    g_fail_signal_phase = 2;
    return (ssize_t)syscall(SYS_sendto, fd, buf, (size_t)4, flags, 0, 0);
  }
  if (g_fail_signal_phase == 2) {
    g_signal_fail_hit = 1;
    g_fail_signal_phase = 0;
    errno = EPIPE;
    return -1;
  }
  return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, 0, 0);
}

static int readn(int fd, uint8_t* p, size_t n) {
  while (n) {
    const ssize_t r = recv(fd, p, n, 0);
    if (r <= 0) return 0;
    p += r, n -= (size_t)r;
  }
  return 1;
}

static int wait_eof(int fd, int timeout_ms) {
  for (;;) {
    struct pollfd pfd = {fd, POLLIN, 0};
    const int r = poll(&pfd, 1, timeout_ms);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return 0;
    char b;
    const ssize_t got = recv(fd, &b, 1, 0);
    if (got == 0) return 1;
    if (got < 0 && errno == EINTR) continue;
    return 0; /* stray trailing byte or error */
  }
}

static double tnow(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int listener_socket(uint16_t* port_out, int rcvbuf) {
  const int ls = socket(AF_INET, SOCK_STREAM, 0);
  if (ls < 0) return -1;
  if (rcvbuf > 0) setsockopt(ls, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t al = sizeof a;
  if (bind(ls, (struct sockaddr*)&a, sizeof a) || listen(ls, 8) ||
      getsockname(ls, (struct sockaddr*)&a, &al)) {
    close(ls);
    return -1;
  }
  *port_out = ntohs(a.sin_port);
  return ls;
}

static void set_out_port(uint16_t port) {
  char out[64];
  snprintf(out, sizeof out, "tcp:127.0.0.1:%u", port);
  setenv("SR_PULSE_OUT", out, 1);
}

static int accept_timeout_ms(int ls, int timeout_ms) {
  struct pollfd pfd = {ls, POLLIN, 0};
  int r;
  do {
    r = poll(&pfd, 1, timeout_ms);
  } while (r < 0 && errno == EINTR);
  if (r <= 0 || !(pfd.revents & POLLIN)) return -1;
  int fd;
  do {
    fd = accept(ls, NULL, NULL);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

static int drain_to_eof(int fd, int timeout_ms) {
  const double deadline = tnow() + timeout_ms / 1000.0;
  for (;;) {
    const double left = deadline - tnow();
    if (left <= 0) return 0;
    struct pollfd pfd = {fd, POLLIN, 0};
    const int r = poll(&pfd, 1, (int)(left * 1000.0) + 1);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return 0;
    char b[4096];
    const ssize_t got = recv(fd, b, sizeof b, 0);
    if (got == 0) return 1;
    if (got < 0) {
      if (errno == EINTR) continue;
      if (errno == ECONNRESET) return 1; /* peer closed the connection */
      return 0;
    }
  }
}

/* (a) Stalled bridge reader: frame send hits the single ~250 ms deadline, closes
 * the socket, and the reconnect backoff prevents an immediate reconnect. */
static int test_stalled_reader_backoff(void) {
  setenv("SR_PULSE_SIGNAL_MS", "500", 1);
  uint16_t port = 0;
  const int ls = listener_socket(&port, 4096);
  if (ls < 0) {
    puts("FAIL: stalled reader listener");
    return 1;
  }
  set_out_port(port);
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m || pa_threaded_mainloop_start(m)) {
    puts("FAIL: stalled reader mainloop");
    close(ls);
    return 1;
  }
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "stall");
  if (!c || pa_context_connect(c, NULL, 0, NULL)) {
    puts("FAIL: stalled reader context");
    close(ls);
    return 1;
  }
  pa_sample_spec ss = {PA_SAMPLE_S16LE, 48000, 2};
  pa_stream* s = pa_stream_new(c, "stall", &ss, NULL);
  if (!s || pa_stream_connect_playback(s, NULL, NULL, 0, NULL, NULL)) {
    puts("FAIL: stalled reader stream");
    close(ls);
    return 1;
  }
  static int16_t small[2 * 480];
  for (int i = 0; i < 2 * 480; ++i) small[i] = 1000;
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);
  const int peer = accept_timeout_ms(ls, 1000);
  if (peer < 0) {
    puts("FAIL: stalled reader initial accept");
    close(ls);
    return 1;
  }
  static int16_t big[2 * 1500000]; /* 6 MB: exceeds any socket send buffer */
  for (size_t i = 0; i < sizeof big / sizeof big[0]; ++i) big[i] = 2000;
  const double t0 = tnow();
  pa_stream_write(s, big, sizeof big, NULL, 0, PA_SEEK_RELATIVE);
  const double dt = tnow() - t0;
  const double t_fail = tnow();
  int fail = 0;
  if (dt < 0.18 || dt > 0.60) {
    printf("FAIL: stalled frame send took %.3f s (want ~0.25 s single deadline)\n", dt);
    fail = 1;
  }
  if (!drain_to_eof(peer, 500)) {
    puts("FAIL: stalled frame send did not close the TCP socket");
    fail = 1;
  }
  close(peer);
  /* An immediate retry must be gated by the 1 s reconnect backoff. */
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);
  const int early = accept_timeout_ms(ls, 200);
  if (early >= 0) {
    puts("FAIL: reconnect attempted before backoff elapsed");
    close(early);
    fail = 1;
  }
  const double wait_s = (t_fail + 1.10) - tnow();
  if (wait_s > 0) usleep((unsigned int)(wait_s * 1e6));
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);
  const int peer2 = accept_timeout_ms(ls, 500);
  if (peer2 < 0) {
    puts("FAIL: no reconnect after backoff");
    fail = 1;
  } else {
    close(peer2);
  }
  pa_stream_disconnect(s);
  pa_stream_unref(s);
  pa_context_disconnect(c);
  pa_context_unref(c);
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
  close(ls);
  return fail;
}

typedef struct {
  int connecting;
  int ready;
  int terminated;
  int last;
} ctx_state_log;

static void ctx_state_cb(pa_context* c, void* ud) {
  ctx_state_log* l = (ctx_state_log*)ud;
  const pa_context_state_t st = pa_context_get_state(c);
  __atomic_store_n(&l->last, (int)st, __ATOMIC_RELAXED);
  if (st == PA_CONTEXT_CONNECTING) __atomic_add_fetch(&l->connecting, 1, __ATOMIC_RELAXED);
  else if (st == PA_CONTEXT_READY) __atomic_add_fetch(&l->ready, 1, __ATOMIC_RELAXED);
  else if (st == PA_CONTEXT_TERMINATED) __atomic_add_fetch(&l->terminated, 1, __ATOMIC_RELAXED);
}

/* (b) Disconnect before READY: TERMINATED fires synchronously exactly once and
 * stale queued transitions from the prior generation never overwrite it. */
static int test_disconnect_before_ready(void) {
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m) {
    puts("FAIL: disconnect mainloop");
    return 1;
  }
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "disc");
  if (!c) {
    puts("FAIL: disconnect context");
    return 1;
  }
  ctx_state_log l;
  memset(&l, 0, sizeof l);
  pa_context_set_state_callback(c, ctx_state_cb, &l);
  int fail = 0;
  pa_context_connect(c, NULL, 0, NULL);
  pa_context_disconnect(c);
  if (pa_context_get_state(c) != PA_CONTEXT_TERMINATED) {
    puts("FAIL: disconnect did not enter TERMINATED synchronously");
    fail = 1;
  }
  if (__atomic_load_n(&l.terminated, __ATOMIC_RELAXED) != 1) {
    printf("FAIL: TERMINATED callback count %d (want 1 synchronous)\n", l.terminated);
    fail = 1;
  }
  if (__atomic_load_n(&l.last, __ATOMIC_RELAXED) != (int)PA_CONTEXT_TERMINATED) {
    puts("FAIL: TERMINATED was not the last synchronous state");
    fail = 1;
  }
  if (pa_threaded_mainloop_start(m)) {
    puts("FAIL: disconnect loop start");
    fail = 1;
  }
  usleep(120000);
  if (pa_context_get_state(c) != PA_CONTEXT_TERMINATED) {
    puts("FAIL: queued transition overwrote TERMINATED");
    fail = 1;
  }
  if (__atomic_load_n(&l.terminated, __ATOMIC_RELAXED) != 1) {
    printf("FAIL: TERMINATED fired %d times\n", l.terminated);
    fail = 1;
  }
  if (__atomic_load_n(&l.ready, __ATOMIC_RELAXED) != 0) {
    printf("FAIL: stale READY delivered %d times\n", l.ready);
    fail = 1;
  }
  pa_context_disconnect(c);
  if (__atomic_load_n(&l.terminated, __ATOMIC_RELAXED) != 1) {
    puts("FAIL: second disconnect refired TERMINATED");
    fail = 1;
  }
  pa_context_unref(c);
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
  return fail;
}

typedef struct {
  int op_ok;
  int op_fail;
  int sub_events;
  int ready;
} flood_stats;

static void flood_op_cb(pa_context* c, int success, void* ud) {
  (void)c;
  flood_stats* st = (flood_stats*)ud;
  if (success) __atomic_add_fetch(&st->op_ok, 1, __ATOMIC_RELAXED);
  else __atomic_add_fetch(&st->op_fail, 1, __ATOMIC_RELAXED);
}

static void flood_sub_cb(pa_context* c, pa_subscription_event_type_t t, uint32_t idx, void* ud) {
  (void)c, (void)t, (void)idx;
  flood_stats* st = (flood_stats*)ud;
  __atomic_add_fetch(&st->sub_events, 1, __ATOMIC_RELAXED);
}

static void flood_state_cb(pa_context* c, void* ud) {
  flood_stats* st = (flood_stats*)ud;
  if (pa_context_get_state(c) == PA_CONTEXT_READY) __atomic_add_fetch(&st->ready, 1, __ATOMIC_RELAXED);
}

/* (c) Disposable notifications coalesce/cap under saturation while critical op
 * and context state jobs are all delivered. */
static int test_notification_saturation(void) {
  int fail = 0;
  pa_cvolume vol;
  pa_cvolume_set(&vol, 2, PA_VOLUME_NORM);
  /* Repeated identical disposable notifications coalesce to one pending job. */
  {
    pa_threaded_mainloop* m = pa_threaded_mainloop_new();
    pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "coal");
    if (!m || !c) {
      puts("FAIL: coalesce setup");
      return 1;
    }
    flood_stats st;
    memset(&st, 0, sizeof st);
    pa_context_set_state_callback(c, flood_state_cb, &st);
    pa_context_set_subscribe_callback(c, flood_sub_cb, &st);
    enum { N = 100 };
    for (int i = 0; i < N; ++i)
      pa_operation_unref(pa_context_set_sink_input_volume(c, 1, &vol, flood_op_cb, &st));
    if (pa_threaded_mainloop_start(m)) {
      puts("FAIL: coalesce loop start");
      return 1;
    }
    for (int i = 0; i < 200 && __atomic_load_n(&st.op_ok, __ATOMIC_RELAXED) < N; ++i) usleep(10000);
    usleep(20000);
    const int subs = __atomic_load_n(&st.sub_events, __ATOMIC_RELAXED);
    if (__atomic_load_n(&st.op_ok, __ATOMIC_RELAXED) != N ||
        __atomic_load_n(&st.op_fail, __ATOMIC_RELAXED) != 0) {
      printf("FAIL: coalesce critical ops ok=%d fail=%d (want %d/0)\n", st.op_ok, st.op_fail, N);
      fail = 1;
    }
    if (subs != 1) {
      printf("FAIL: identical disposable notifications delivered %d times (want 1)\n", subs);
      fail = 1;
    }
    pa_threaded_mainloop_stop(m);
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
  }
  /* Unique disposable notifications hit the queue cap; critical jobs still all run. */
  {
    pa_threaded_mainloop* m = pa_threaded_mainloop_new();
    pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "sat");
    if (!m || !c) {
      puts("FAIL: saturation setup");
      return 1;
    }
    flood_stats st;
    memset(&st, 0, sizeof st);
    pa_context_set_state_callback(c, flood_state_cb, &st);
    pa_context_set_subscribe_callback(c, flood_sub_cb, &st);
    pa_context_connect(c, NULL, 0, NULL);
    enum { N = 400 };
    for (int i = 0; i < N; ++i)
      pa_operation_unref(pa_context_set_sink_input_volume(c, (uint32_t)i, &vol, flood_op_cb, &st));
    if (pa_threaded_mainloop_start(m)) {
      puts("FAIL: saturation loop start");
      return 1;
    }
    for (int i = 0; i < 500 && __atomic_load_n(&st.op_ok, __ATOMIC_RELAXED) < N; ++i) usleep(10000);
    usleep(20000);
    const int subs = __atomic_load_n(&st.sub_events, __ATOMIC_RELAXED);
    if (__atomic_load_n(&st.op_ok, __ATOMIC_RELAXED) != N ||
        __atomic_load_n(&st.op_fail, __ATOMIC_RELAXED) != 0) {
      printf("FAIL: saturation critical ops ok=%d fail=%d (want %d/0)\n", st.op_ok, st.op_fail, N);
      fail = 1;
    }
    if (__atomic_load_n(&st.ready, __ATOMIC_RELAXED) != 1 ||
        pa_context_get_state(c) != PA_CONTEXT_READY) {
      puts("FAIL: critical context READY job was lost under notification flood");
      fail = 1;
    }
    if (subs <= 0 || subs >= N || subs > 256) {
      printf("FAIL: disposable notifications delivered %d (want bounded 1..256, < %d)\n", subs, N);
      fail = 1;
    }
    pa_context_disconnect(c);
    pa_threaded_mainloop_stop(m);
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
  }
  return fail;
}

typedef struct {
  int count;
} reent_state;

static void reent_cb(pa_context* c, int success, void* ud) {
  (void)success;
  reent_state* r = (reent_state*)ud;
  __atomic_add_fetch(&r->count, 1, __ATOMIC_RELAXED);
  pa_operation* op = pa_context_subscribe(c, PA_SUBSCRIPTION_MASK_ALL, reent_cb, r);
  if (op) pa_operation_unref(op);
}

/* (d) A self-replenishing callback cannot starve pa_threaded_mainloop_stop. */
static int test_reentrant_stop(void) {
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m) {
    puts("FAIL: reentrant mainloop");
    return 1;
  }
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "reent");
  if (!c) {
    puts("FAIL: reentrant context");
    return 1;
  }
  reent_state r;
  r.count = 0;
  int fail = 0;
  if (pa_threaded_mainloop_start(m)) {
    puts("FAIL: reentrant loop start");
    pa_context_unref(c);
    return 1;
  }
  pa_operation_unref(pa_context_subscribe(c, PA_SUBSCRIPTION_MASK_ALL, reent_cb, &r));
  for (int i = 0; i < 200 && __atomic_load_n(&r.count, __ATOMIC_RELAXED) < 128; ++i) usleep(5000);
  if (__atomic_load_n(&r.count, __ATOMIC_RELAXED) < 128) {
    puts("FAIL: reentrant callback did not make bounded progress");
    fail = 1;
  }
  const int before = __atomic_load_n(&r.count, __ATOMIC_RELAXED);
  const double t0 = tnow();
  pa_threaded_mainloop_stop(m);
  const double dt = tnow() - t0;
  const int after = __atomic_load_n(&r.count, __ATOMIC_RELAXED);
  if (dt >= 1.0) {
    printf("FAIL: stop took %.3f s with reentrant jobs\n", dt);
    fail = 1;
  }
  if (after - before > 256) {
    printf("FAIL: stop dispatched %d extra reentrant jobs (want bounded)\n", after - before);
    fail = 1;
  }
  usleep(30000);
  if (__atomic_load_n(&r.count, __ATOMIC_RELAXED) != after) {
    puts("FAIL: reentrant callback ran after mainloop stop returned");
    fail = 1;
  }
  pa_context_unref(c);
  pa_threaded_mainloop_free(m);
  return fail;
}

typedef struct {
  int connecting;
  int terminated;
  int ready;
} sync_disconnect_log;

static void sync_disconnect_cb(pa_context* c, void* ud) {
  sync_disconnect_log* l = (sync_disconnect_log*)ud;
  const pa_context_state_t st = pa_context_get_state(c);
  if (st == PA_CONTEXT_CONNECTING) {
    __atomic_add_fetch(&l->connecting, 1, __ATOMIC_RELAXED);
    pa_context_disconnect(c);
    pa_context_unref(c);
  } else if (st == PA_CONTEXT_TERMINATED) {
    __atomic_add_fetch(&l->terminated, 1, __ATOMIC_RELAXED);
  } else if (st == PA_CONTEXT_READY) {
    __atomic_add_fetch(&l->ready, 1, __ATOMIC_RELAXED);
  }
}

/* (e) A synchronous CONNECTING callback disconnects and drops the caller's
 * last reference. connect must hold its own reference through the callback
 * and must not post AUTHORIZING/SETTING_NAME/READY afterwards. */
static int test_sync_connecting_disconnect_unref(void) {
  int fail = 0;
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m) {
    puts("FAIL: sync disconnect mainloop");
    return 1;
  }
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "syncdisc");
  if (!c) {
    puts("FAIL: sync disconnect context");
    pa_threaded_mainloop_free(m);
    return 1;
  }
  sync_disconnect_log l;
  memset(&l, 0, sizeof l);
  pa_context_set_state_callback(c, sync_disconnect_cb, &l);
  pa_context_connect(c, NULL, 0, NULL);
  /* The callback dropped the caller's reference, so c may already be freed. */
  if (__atomic_load_n(&l.connecting, __ATOMIC_RELAXED) != 1 ||
      __atomic_load_n(&l.terminated, __ATOMIC_RELAXED) != 1) {
    printf("FAIL: sync connect state counts connecting=%d terminated=%d\n", l.connecting, l.terminated);
    fail = 1;
  }
  if (pa_threaded_mainloop_start(m)) {
    puts("FAIL: sync disconnect loop start");
    fail = 1;
  } else {
    usleep(80000);
    if (__atomic_load_n(&l.ready, __ATOMIC_RELAXED) != 0) {
      printf("FAIL: stale READY delivered %d times after sync disconnect\n", l.ready);
      fail = 1;
    }
    if (__atomic_load_n(&l.terminated, __ATOMIC_RELAXED) != 1) {
      printf("FAIL: sync disconnect terminated count %d (want 1)\n", l.terminated);
      fail = 1;
    }
    pa_threaded_mainloop_stop(m);
  }
  pa_threaded_mainloop_free(m);
  return fail;
}

typedef struct {
  int entered;
  int underflow;
} final_unref_state;

static void final_unref_block_cb(pa_context* c, int success, void* ud) {
  (void)c, (void)success;
  final_unref_state* st = (final_unref_state*)ud;
  __atomic_store_n(&st->entered, 1, __ATOMIC_RELEASE);
  struct timespec ts = {0, 200000000};
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
  }
}

static void final_unref_underflow_cb(pa_stream* s, void* ud) {
  (void)s;
  final_unref_state* st = (final_unref_state*)ud;
  __atomic_add_fetch(&st->underflow, 1, __ATOMIC_RELAXED);
}

/* (f) Final stream unref while the loop thread runs stream_clock under the
 * mainloop lock. The unref must serialize on the lock before dropping refs to
 * zero, and stream_clock must never post a notification that resurrects a
 * stream at refs <= 0 (which would later release a freed stream). */
static int test_final_unref_vs_stream_clock(void) {
  int fail = 0;
  setenv("SR_PULSE_OUT", "/dev/null", 1);
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m) {
    puts("FAIL: final unref mainloop");
    return 1;
  }
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "finalunref");
  if (!c) {
    puts("FAIL: final unref context");
    pa_threaded_mainloop_free(m);
    return 1;
  }
  pa_context_connect(c, NULL, 0, NULL);
  pa_sample_spec ss = {PA_SAMPLE_S16LE, 48000, 2};
  pa_stream* s = pa_stream_new(c, "unref", &ss, NULL);
  if (!s) {
    puts("FAIL: final unref stream");
    pa_threaded_mainloop_free(m);
    return 1;
  }
  final_unref_state st;
  memset(&st, 0, sizeof st);
  pa_stream_set_underflow_callback(s, final_unref_underflow_cb, &st);
  if (pa_stream_connect_playback(s, NULL, NULL, 0, NULL, NULL)) {
    puts("FAIL: final unref connect");
    pa_stream_unref(s);
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
    return 1;
  }
  int16_t frame[2] = {0, 0};
  if (pa_stream_write(s, frame, sizeof frame, NULL, 0, PA_SEEK_RELATIVE)) {
    puts("FAIL: final unref write");
    pa_stream_unref(s);
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
    return 1;
  }
  /* Queue the blocking critical job last: the loop holds m->mx in it after the
   * READY/started jobs have run, with the stream at refs == 1. */
  pa_operation* op = pa_context_subscribe(c, PA_SUBSCRIPTION_MASK_ALL, final_unref_block_cb, &st);
  if (op) pa_operation_unref(op);
  if (pa_threaded_mainloop_start(m)) {
    puts("FAIL: final unref loop start");
    pa_stream_unref(s);
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
    return 1;
  }
  for (int i = 0; i < 200 && !__atomic_load_n(&st.entered, __ATOMIC_ACQUIRE); ++i) usleep(1000);
  if (!__atomic_load_n(&st.entered, __ATOMIC_ACQUIRE)) {
    puts("FAIL: final unref blocking callback did not run");
    fail = 1;
  } else {
    usleep(5000);
    /* Last reference: must block on m->mx until the loop finishes clocking s. */
    pa_stream_unref(s);
    for (int i = 0; i < 300 && __atomic_load_n(&st.underflow, __ATOMIC_RELAXED) < 1; ++i) usleep(1000);
    if (__atomic_load_n(&st.underflow, __ATOMIC_RELAXED) != 1) {
      printf("FAIL: final unref underflow count %d (want 1)\n", st.underflow);
      fail = 1;
    }
  }
  pa_threaded_mainloop_stop(m);
  pa_context_disconnect(c);
  pa_context_unref(c);
  pa_threaded_mainloop_free(m);
  return fail;
}

typedef struct {
  int creating;
  int terminated;
  int ready;
} stream_disc_log;

static void stream_disc_cb(pa_stream* s, void* ud) {
  stream_disc_log* l = (stream_disc_log*)ud;
  const pa_stream_state_t st = pa_stream_get_state(s);
  if (st == PA_STREAM_CREATING) {
    __atomic_add_fetch(&l->creating, 1, __ATOMIC_RELAXED);
    pa_stream_disconnect(s);
    pa_stream_unref(s);
  } else if (st == PA_STREAM_TERMINATED) {
    __atomic_add_fetch(&l->terminated, 1, __ATOMIC_RELAXED);
  } else if (st == PA_STREAM_READY) {
    __atomic_add_fetch(&l->ready, 1, __ATOMIC_RELAXED);
  }
}

/* (g) A synchronous CREATING callback disconnects and unrefs its stream:
 * connect must not queue READY afterwards and the stream must stay TERMINATED. */
static int test_creating_disconnect_unref(void) {
  int fail = 0;
  setenv("SR_PULSE_OUT", "/dev/null", 1);
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m) {
    puts("FAIL: creating disconnect mainloop");
    return 1;
  }
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "sdisc");
  if (!c) {
    puts("FAIL: creating disconnect context");
    pa_threaded_mainloop_free(m);
    return 1;
  }
  if (pa_context_connect(c, NULL, 0, NULL)) {
    puts("FAIL: creating disconnect context connect");
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
    return 1;
  }
  pa_sample_spec ss = {PA_SAMPLE_S16LE, 48000, 2};
  pa_stream* s = pa_stream_new(c, "sdisc", &ss, NULL);
  if (!s) {
    puts("FAIL: creating disconnect stream");
    pa_context_unref(c);
    pa_threaded_mainloop_free(m);
    return 1;
  }
  pa_stream_ref(s); /* inspection reference kept across the callback's unref */
  stream_disc_log l;
  memset(&l, 0, sizeof l);
  pa_stream_set_state_callback(s, stream_disc_cb, &l);
  pa_stream_connect_playback(s, NULL, NULL, 0, NULL, NULL);
  if (__atomic_load_n(&l.creating, __ATOMIC_RELAXED) != 1) {
    printf("FAIL: synchronous CREATING callback count %d (want 1)\n", l.creating);
    fail = 1;
  }
  if (pa_threaded_mainloop_start(m)) {
    puts("FAIL: creating disconnect loop start");
    fail = 1;
  } else {
    usleep(80000);
    if (pa_stream_get_state(s) != PA_STREAM_TERMINATED) {
      printf("FAIL: stream state %d after disconnect (want TERMINATED)\n",
             (int)pa_stream_get_state(s));
      fail = 1;
    }
    if (__atomic_load_n(&l.ready, __ATOMIC_RELAXED) != 0) {
      printf("FAIL: stale READY delivered %d times after stream disconnect\n", l.ready);
      fail = 1;
    }
    pa_threaded_mainloop_stop(m);
  }
  pa_stream_unref(s);
  pa_context_disconnect(c);
  pa_context_unref(c);
  pa_threaded_mainloop_free(m);
  return fail;
}

/* (h) Starting the mainloop while already holding its public lock must complete
 * promptly: the startup handshake uses its own nonrecursive mutex and cond. */
static int test_start_while_locked(void) {
  int fail = 0;
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m) {
    puts("FAIL: start locked mainloop");
    return 1;
  }
  pa_threaded_mainloop_lock(m);
  const double t0 = tnow();
  if (pa_threaded_mainloop_start(m)) {
    puts("FAIL: start while locked");
    pa_threaded_mainloop_unlock(m);
    pa_threaded_mainloop_free(m);
    return 1;
  }
  const double dt = tnow() - t0;
  pa_threaded_mainloop_unlock(m);
  if (dt >= 1.0) {
    printf("FAIL: start while locked took %.3f s\n", dt);
    fail = 1;
  }
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
  return fail;
}

int main(void) {
  const int ls = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET, a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t al = sizeof a;
  if (bind(ls, (struct sockaddr*)&a, sizeof a) || listen(ls, 1) || getsockname(ls, (struct sockaddr*)&a, &al)) return 2;
  char out[64];
  snprintf(out, sizeof out, "tcp:127.0.0.1:%u", ntohs(a.sin_port));
  setenv("SR_PULSE_OUT", out, 1);

  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  pa_threaded_mainloop_start(m);
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "t");
  pa_context_connect(c, NULL, 0, NULL);
  pa_sample_spec ss = {PA_SAMPLE_S16LE, 48000, 2};
  pa_stream* s = pa_stream_new(c, "music", &ss, NULL);
  pa_stream_connect_playback(s, NULL, NULL, 0, NULL, NULL);
  setvbuf(stdout, NULL, _IONBF, 0);
  static int16_t small[2 * 480], big[2 * 48000];
  for (int i = 0; i < 2 * 480; ++i) small[i] = 1000;
  for (int i = 0; i < 2 * 48000; ++i) big[i] = 2000;
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);  /* connects, sends PCM */
  const int fd = accept(ls, NULL, NULL);
  pa_operation_unref(pa_stream_flush(s, NULL, NULL));
  pa_stream_write(s, big, sizeof big, NULL, 0, PA_SEEK_RELATIVE);  /* FLUSH, then PCM (buffer grows) */
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);  /* PCM only */

  int fail = 0;
  const struct { uint8_t type; uint32_t len; int16_t v; } want[] = {
      {1, sizeof small, 1000}, {4, 0, 0}, {1, sizeof big, 2000}, {1, sizeof small, 1000}};
  static uint8_t body[sizeof big];
  for (size_t k = 0; k < sizeof want / sizeof want[0]; ++k) {
    uint8_t h[5];
    if (!readn(fd, h, 5)) { puts("FAIL: stream ended"); return 1; }
    const uint32_t len = h[1] | h[2] << 8 | h[3] << 16 | (uint32_t)h[4] << 24;
    if (h[0] != want[k].type || len != want[k].len || len > sizeof body || !readn(fd, body, len)) {
      printf("FAIL: frame %zu: type %u len %u (want %u / %u)\n", k, h[0], len, want[k].type, want[k].len);
      return 1;
    }
    int16_t v0, vl;
    if (len) {
      memcpy(&v0, body, 2), memcpy(&vl, body + len - 2, 2);
      if (v0 != want[k].v || vl != want[k].v) printf("FAIL: frame %zu: samples %d..%d\n", k, v0, vl), fail = 1;
    }
  }
  /* AUDIO_SIGNAL (type 6) telemetry: never before the PCM frame. SR_PULSE_SIGNAL_MS=0
   * makes the next write emit PCM then one signal carrying pre-gain peak and gain. */
  setenv("SR_PULSE_SIGNAL_MS", "0", 1);
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);
  const struct { uint8_t type; uint32_t len; int16_t v; uint16_t peak, gain; } want2[] = {
      {1, sizeof small, 1000, 0, 0}, {6, 4, 0, 1000, 1000}};
  for (size_t k = 0; k < sizeof want2 / sizeof want2[0]; ++k) {
    uint8_t h[5];
    if (!readn(fd, h, 5)) { puts("FAIL: signal stream ended"); return 1; }
    const uint32_t len = h[1] | h[2] << 8 | h[3] << 16 | (uint32_t)h[4] << 24;
    if (h[0] != want2[k].type || len != want2[k].len || len > sizeof body || !readn(fd, body, len)) {
      printf("FAIL: signal frame %zu: type %u len %u (want %u / %u)\n", k, h[0], len, want2[k].type,
             want2[k].len);
      return 1;
    }
    if (want2[k].type == 1) {
      int16_t v0, vl;
      memcpy(&v0, body, 2), memcpy(&vl, body + len - 2, 2);
      if (v0 != want2[k].v || vl != want2[k].v) printf("FAIL: signal PCM samples %d..%d\n", v0, vl), fail = 1;
    } else {
      const uint16_t peak = (uint16_t)(body[0] | body[1] << 8);
      const uint16_t gain = (uint16_t)(body[2] | body[3] << 8);
      if (peak != want2[k].peak || gain != want2[k].gain) {
        printf("FAIL: signal telemetry peak %u gain %u (want %u / %u)\n", peak, gain, want2[k].peak,
               want2[k].gain);
        fail = 1;
      }
    }
  }
  /* Short AUDIO_SIGNAL write: only the 4-byte header prefix reaches the peer,
   * then the retry fails. The client must close the connection at once (no
   * trailing frame bytes) so the partial frame can never corrupt the stream. */
  g_fail_signal_phase = 1;
  g_signal_short_hit = 0;
  g_signal_fail_hit = 0;
  pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);
  {
    uint8_t h[5];
    if (!readn(fd, h, 5)) { puts("FAIL: short-signal PCM header missing"); return 1; }
    const uint32_t len = h[1] | h[2] << 8 | h[3] << 16 | (uint32_t)h[4] << 24;
    if (h[0] != 1 || len != sizeof small || len > sizeof body || !readn(fd, body, len)) {
      printf("FAIL: short-signal PCM frame type %u len %u\n", h[0], len);
      return 1;
    }
    uint8_t prefix[4];
    if (!readn(fd, prefix, 4)) { puts("FAIL: short-signal prefix missing"); return 1; }
    if (prefix[0] != 6 || prefix[1] != 4 || prefix[2] != 0 || prefix[3] != 0) {
      printf("FAIL: short-signal prefix %02x %02x %02x %02x\n", prefix[0], prefix[1], prefix[2],
             prefix[3]);
      return 1;
    }
    if (!g_signal_short_hit || !g_signal_fail_hit) {
      puts("FAIL: AUDIO_SIGNAL short-write interposer not triggered");
      return 1;
    }
    if (!wait_eof(fd, 500)) {
      puts("FAIL: partial AUDIO_SIGNAL did not close the connection cleanly");
      return 1;
    }
  }
  close(fd);

  /* The failed signal write closed out_fd: a later write reconnects on its
   * retry and resumes with a valid PCM frame. */
  int fd2 = -1;
  for (int attempt = 0; attempt < 30 && fd2 < 0; ++attempt) {
    pa_stream_write(s, small, sizeof small, NULL, 0, PA_SEEK_RELATIVE);
    struct pollfd ap = {ls, POLLIN, 0};
    int ar;
    do {
      ar = poll(&ap, 1, 100);
    } while (ar < 0 && errno == EINTR);
    if (ar > 0 && (ap.revents & POLLIN)) fd2 = accept(ls, NULL, NULL);
  }
  if (fd2 < 0) {
    puts("FAIL: no reconnect after failed AUDIO_SIGNAL send");
    return 1;
  }
  {
    uint8_t h[5];
    if (!readn(fd2, h, 5)) { puts("FAIL: reconnect PCM header missing"); return 1; }
    const uint32_t len = h[1] | h[2] << 8 | h[3] << 16 | (uint32_t)h[4] << 24;
    if (h[0] != 1 || len != sizeof small || len > sizeof body || !readn(fd2, body, len)) {
      printf("FAIL: reconnect PCM frame type %u len %u\n", h[0], len);
      return 1;
    }
  }
  close(fd2);
  pa_stream_disconnect(s);
  pa_stream_unref(s);
  pa_context_disconnect(c);
  pa_context_unref(c);
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
  close(ls);
  fail |= test_stalled_reader_backoff();
  fail |= test_disconnect_before_ready();
  fail |= test_notification_saturation();
  fail |= test_reentrant_stop();
  fail |= test_sync_connecting_disconnect_unref();
  fail |= test_final_unref_vs_stream_clock();
  fail |= test_creating_disconnect_unref();
  fail |= test_start_while_locked();
  puts(fail ? "FAILED" : "flush framing ok");
  fflush(stdout);
  return fail;
}
