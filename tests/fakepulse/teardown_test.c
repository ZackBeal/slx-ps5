// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Regression: Soloist releases audio after a long pause by unreffing the context
 * before the stream (crashed slx on the PS5, 2026-12-08). Run under ASan. */
#include <pulse/context.h>
#include <pulse/stream.h>
#include <pulse/thread-mainloop.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
  setenv("SR_PULSE_OUT", "/dev/null", 1);
  pa_threaded_mainloop* m = pa_threaded_mainloop_new();
  pa_threaded_mainloop_start(m);
  pa_context* c = pa_context_new(pa_threaded_mainloop_get_api(m), "t");
  pa_context_connect(c, NULL, 0, NULL);
  pa_sample_spec ss = {PA_SAMPLE_FLOAT32LE, 44100, 2};
  pa_stream* s = pa_stream_new(c, "music", &ss, NULL);
  pa_stream_connect_playback(s, NULL, NULL, 0, NULL, NULL);
  float buf[2 * 441] = {0};
  pa_stream_write(s, buf, sizeof buf, NULL, 0, PA_SEEK_RELATIVE);
  pa_stream_cork(s, 1, NULL, NULL);
  usleep(100000);
  /* Soloist's order: disconnect, context gone first, then the stream */
  pa_stream_disconnect(s);
  pa_context_disconnect(c);
  pa_context_unref(c);
  usleep(50000);
  pa_stream_unref(s);
  pa_threaded_mainloop_stop(m);
  pa_threaded_mainloop_free(m);
  puts("teardown ok");
  return 0;
}
