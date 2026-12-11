// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Fake libpulse -> radio framing: pa_stream_flush (Soloist on a skip / seek) reaches the radio as
 * a FLUSH frame (type 4) right before the next audio, never in the middle of a PCM frame; the
 * reused output buffer grows for a big write. Part of ctest when the PulseAudio headers are
 * installed; under ASan:
 *   cc -fsanitize=address,undefined -g tests/fakepulse/flush_test.c src/fakepulse/fake_pulse.c -lpthread -lm
 *   ASAN_OPTIONS=detect_leaks=0 ./a.out
 * (leak reports are expected: pa_threaded_mainloop_free keeps the loop on purpose, see there) */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pulse/context.h>
#include <pulse/stream.h>
#include <pulse/thread-mainloop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int readn(int fd, uint8_t* p, size_t n) {
  while (n) {
    const ssize_t r = recv(fd, p, n, 0);
    if (r <= 0) return 0;
    p += r, n -= (size_t)r;
  }
  return 1;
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
  close(fd);
  pa_stream_disconnect(s);
  pa_stream_unref(s);
  pa_context_disconnect(c);
  pa_context_unref(c);
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
  close(ls);
  puts(fail ? "FAILED" : "flush framing ok");
  fflush(stdout);
  return fail;
}
