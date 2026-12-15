// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Regression: Soloist stream teardown/reconnect must never deadlock on a leaked
 * or unboundedly blocking TCP output. Rapid teardown (no sleeps) closes the TCP
 * connection at once (the server sees EOF within 500 ms), a second stream on a
 * fresh mainloop/context reconnects to the same server and delivers valid PCM,
 * and writes to a stalled/unaccepted listener stay bounded (well under 3 s).
 * Under ASan: cc -fsanitize=address,undefined -g
 *               tests/fakepulse/reconnect_test.c fakepulse/fake_pulse.c -lpthread -lm
 *             ASAN_OPTIONS=detect_leaks=0 ./a.out
 * (leak reports are expected: pa_threaded_mainloop_free keeps the loop on purpose) */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pulse/context.h>
#include <pulse/stream.h>
#include <pulse/thread-mainloop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now_s(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int remaining_ms(double deadline) {
  const double left = deadline - now_s();
  return left <= 0 ? 0 : (int)(left * 1000.0);
}

/* Read exactly n bytes before deadline; 1 on success, 0 on EOF/timeout/error. */
static int read_exact(int fd, uint8_t* p, size_t n, double deadline) {
  while (n > 0) {
    const int ms = remaining_ms(deadline);
    if (ms <= 0) return 0;
    struct pollfd pfd = {fd, POLLIN, 0};
    const int r = poll(&pfd, 1, ms);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0 || (pfd.revents & POLLNVAL)) return 0;
    const ssize_t got = recv(fd, p, n, 0);
    if (got == 0) return 0;
    if (got < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    p += (size_t)got;
    n -= (size_t)got;
  }
  return 1;
}

/* 1 once the peer has closed (EOF) before deadline, else 0. */
static int wait_eof(int fd, double deadline) {
  while (now_s() < deadline) {
    const int ms = remaining_ms(deadline);
    if (ms <= 0) return 0;
    struct pollfd pfd = {fd, POLLIN, 0};
    const int r = poll(&pfd, 1, ms);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return 0;
    if (pfd.revents & POLLNVAL) return 0;
    char b;
    const ssize_t got = recv(fd, &b, 1, 0);
    if (got == 0) return 1;
    if (got < 0 && errno != EINTR) return 0;
    /* stray byte (should not happen after a consumed frame): keep waiting for EOF */
  }
  return 0;
}

static int accept_timeout(int ls, double timeout_s) {
  struct pollfd pfd = {ls, POLLIN, 0};
  int r;
  do {
    r = poll(&pfd, 1, (int)(timeout_s * 1000.0));
  } while (r < 0 && errno == EINTR);
  if (r <= 0) return -1;
  int fd;
  do {
    fd = accept(ls, NULL, NULL);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

static int make_listener(uint16_t* port_out, int rcvbuf) {
  const int ls = socket(AF_INET, SOCK_STREAM, 0);
  if (ls < 0) return -1;
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t al = sizeof a;
  if (rcvbuf > 0) setsockopt(ls, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
  if (bind(ls, (struct sockaddr*)&a, sizeof a) || listen(ls, 8) ||
      getsockname(ls, (struct sockaddr*)&a, &al))
    return -1;
  *port_out = ntohs(a.sin_port);
  return ls;
}

static void set_out(uint16_t port) {
  char out[64];
  snprintf(out, sizeof out, "tcp:127.0.0.1:%u", port);
  setenv("SR_PULSE_OUT", out, 1);
}

/* Fresh mainloop/context/stream ready to write. */
static int make_stream(pa_threaded_mainloop** m_out, pa_context** c_out, pa_stream** s_out) {
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  if (!m || pa_threaded_mainloop_start(m)) return -1;
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "t");
  if (!c || pa_context_connect(c, NULL, 0, NULL)) return -1;
  pa_sample_spec ss = {PA_SAMPLE_S16LE, 48000, 2};
  pa_stream* s = pa_stream_new(c, "music", &ss, NULL);
  if (!s || pa_stream_connect_playback(s, NULL, NULL, 0, NULL, NULL)) return -1;
  *m_out = m, *c_out = c, *s_out = s;
  return 0;
}

/* Soloist-style rapid teardown: deliberately no usleep between any of these. */
static void teardown_rapid(pa_stream* s, pa_context* c, pa_threaded_mainloop* m) {
  pa_stream_disconnect(s);
  pa_stream_unref(s);
  pa_context_disconnect(c);
  pa_context_unref(c);
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
}

/* Read one frame and check type/length and that every sample equals want. */
static int check_frame(int fd, uint8_t want_type, int16_t want, double deadline) {
  uint8_t h[5];
  if (!read_exact(fd, h, sizeof h, deadline)) {
    printf("FAIL: no frame header (want type %u)\n", want_type);
    return 0;
  }
  const uint32_t len = (uint32_t)h[1] | (uint32_t)h[2] << 8 | (uint32_t)h[3] << 16 | (uint32_t)h[4] << 24;
  if (h[0] != want_type) {
    printf("FAIL: frame type %u (want %u)\n", h[0], want_type);
    return 0;
  }
  static uint8_t body[8192];
  if (len > sizeof body || !read_exact(fd, body, len, deadline)) {
    printf("FAIL: frame body type %u len %u\n", want_type, len);
    return 0;
  }
  for (uint32_t i = 0; i + 1 < len; i += 2) {
    int16_t v;
    memcpy(&v, body + i, 2);
    if (v != want) {
      printf("FAIL: frame sample %d (want %d)\n", v, want);
      return 0;
    }
  }
  return 1;
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  int fail = 0;
  static int16_t buf[2 * 480];
  for (size_t i = 0; i < sizeof buf / sizeof buf[0]; ++i) buf[i] = 1000;

  uint16_t port = 0;
  const int ls = make_listener(&port, 0);
  if (ls < 0) {
    puts("FAIL: listener");
    return 1;
  }

  /* 1+2: rapid teardown sees EOF at once; a fresh stream reconnects cleanly. */
  for (int phase = 0; phase < 2; ++phase) {
    set_out(port);
    pa_threaded_mainloop *m = NULL;
    pa_context* c = NULL;
    pa_stream* s = NULL;
    if (make_stream(&m, &c, &s)) {
      printf("FAIL: phase %d setup\n", phase);
      return 1;
    }
    int16_t want = 1000;
    if (phase == 1) {
      want = 3000;
      for (size_t i = 0; i < sizeof buf / sizeof buf[0]; ++i) buf[i] = want;
    }
    pa_stream_write(s, buf, sizeof buf, NULL, 0, PA_SEEK_RELATIVE); /* connects, sends PCM */
    const int fd = accept_timeout(ls, 2.0);
    if (fd < 0) {
      printf("FAIL: phase %d: no accept\n", phase);
      fail = 1;
      teardown_rapid(s, c, m);
      continue;
    }
    if (!check_frame(fd, 1, want, now_s() + 2.0)) {
      printf("FAIL: phase %d: bad PCM frame\n", phase);
      fail = 1;
    }
    if (phase == 0) {
      const double t0 = now_s();
      teardown_rapid(s, c, m); /* no usleep anywhere in here */
      if (!wait_eof(fd, t0 + 0.5)) {
        puts("FAIL: server did not see EOF within 500 ms of rapid teardown");
        fail = 1;
      }
    } else {
      teardown_rapid(s, c, m);
    }
    close(fd);
  }
  close(ls);

  /* 3: stalled/unaccepted listener: ~6 MB of writes must stay bounded. */
  uint16_t port3 = 0;
  const int ls3 = make_listener(&port3, 16384); /* small SO_RCVBUF before listen(): send timeout is deterministic */
  if (ls3 < 0) {
    puts("FAIL: stalled listener");
    return 1;
  }
  set_out(port3); /* never accepted below */
  pa_threaded_mainloop *m = NULL;
  pa_context* c = NULL;
  pa_stream* s = NULL;
  if (make_stream(&m, &c, &s)) {
    puts("FAIL: stalled setup");
    return 1;
  }
  enum { CHUNK = 192 * 1024, CHUNKS = 32 }; /* 192 KB x 32 = ~6 MB */
  int16_t* chunk = malloc(CHUNK);
  if (!chunk) {
    puts("FAIL: chunk alloc");
    return 1;
  }
  for (size_t i = 0; i < CHUNK / 2; ++i) chunk[i] = 1234;
  const double t0 = now_s();
  for (int i = 0; i < CHUNKS; ++i)
    pa_stream_write(s, chunk, CHUNK, NULL, 0, PA_SEEK_RELATIVE);
  const double write_s = now_s() - t0;
  const double t1 = now_s();
  teardown_rapid(s, c, m);
  const double teardown_s = now_s() - t1;
  free(chunk);
  close(ls3);
  printf("stalled writes: %.3f s for %d x %d bytes, teardown %.3f s\n", write_s, CHUNKS, CHUNK,
         teardown_s);
  if (write_s >= 3.0) {
    puts("FAIL: pa_stream_write blocked unboundedly on a stalled listener");
    fail = 1;
  }
  if (teardown_s >= 1.0) {
    puts("FAIL: teardown hung on a stalled listener");
    fail = 1;
  }

  puts(fail ? "FAILED" : "reconnect ok");
  fflush(stdout);
  return fail;
}
