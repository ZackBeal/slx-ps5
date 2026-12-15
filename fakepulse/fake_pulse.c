// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* fake libpulse.so.0: just enough of the PulseAudio client API (threaded mainloop,
 * context, one playback stream) for Spotify Soloist to play into, without a sound
 * server. Audio is converted to s16le stereo 48 kHz and written to a pipe/file
 * (SR_PULSE_OUT), paced like a real sound card so the client streams in real time.
 *
 * Our own implementation written against the public pulse headers API; the client
 * (Soloist) is not modified. Env:
 *   SR_PULSE_OUT=unix:/path  send PCM to a local stream socket (the bridge listens;
 *                        reconnects on its own, never blocks or signals the client)
 *   SR_PULSE_OUT=tcp:HOST:PORT  send framed PCM to radio305-core.elf's net source
 *                        ([u8 1][u32 len][pcm], see src/source/net_source.hpp)
 *   SR_PULSE_OUT=/path   or write it to a file (testing)
 *   SR_PULSE_LOG=1       log every call to stderr (to learn what a client uses)
 *   SR_PULSE_VOLUME=fixed  ignore the client's stream volume (the Spotify app's
 *                        slider): always full level; "cubic" (default) follows it
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <pulse/context.h>
#include <pulse/error.h>
#include <pulse/introspect.h>
#include <pulse/operation.h>
#include <pulse/proplist.h>
#include <pulse/sample.h>
#include <pulse/stream.h>
#include <pulse/subscribe.h>
#include <pulse/thread-mainloop.h>
#include <pulse/timeval.h>
#include <pulse/volume.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>

#define API __attribute__((visibility("default")))
#define OUT_RATE 48000

#ifndef SLX_BUILTIN
/* Standalone fakepulse test build: no slx.h, so provide a local equality check. */
static inline int slx_streq(const char* a, const char* b) {
  while (*a && *a == *b) { ++a; ++b; }
  return (unsigned char)*a == (unsigned char)*b;
}
#endif

#ifdef SLX_BUILTIN
/* Built into the slx loader: callbacks are guest code and must run with the
 * guest's %fs (see port/slx). Threads of our own get a guest TCB on demand. */
#include "slx.h"
static void* cb_tcb(void) {
  slx_tcb* t = slx_cur();
  return t ? t : slx_new_tcb();
}
#define U(x) ((uint64_t)(uintptr_t)(x))
#define CALL1(f, a) slx_call_guest((void*)(f), cb_tcb(), U(a), 0, 0, 0)
#define CALL2(f, a, b) slx_call_guest((void*)(f), cb_tcb(), U(a), U(b), 0, 0)
#define CALL3(f, a, b, c) slx_call_guest((void*)(f), cb_tcb(), U(a), U(b), U(c), 0)
#define CALL4(f, a, b, c, d) slx_call_guest((void*)(f), cb_tcb(), U(a), U(b), U(c), U(d))
#else
/* host: callbacks are plain functions; through void* since their real types differ per callback */
#define CALL1(f, a) ((void (*)(void*))(void*)(f))((void*)(a))
#define CALL2(f, a, b) ((void (*)(void*, void*))(void*)(f))((void*)(a), (void*)(b))
#define CALL3(f, a, b, c) ((void (*)(void*, int, void*))(void*)(f))((void*)(a), (int)(b), (void*)(c))
#define CALL4(f, a, b, c, d) \
  ((void (*)(void*, uintptr_t, uintptr_t, void*))(void*)(f))((void*)(a), (uintptr_t)(b), (uintptr_t)(c), (void*)(d))
#endif

static int g_log = -1;
static void lg(const char* fmt, ...) {
  if (g_log < 0) g_log = getenv("SR_PULSE_LOG") != NULL;
  if (!g_log) return;
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "[fakepulse] ");
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
}

static double now_s(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* ------------------------------------------------------------------ deferred calls */
/* Callbacks run on the mainloop thread with the lock held, like real libpulse. */
typedef struct job {
  void (*fn)(void* a, void* b, intptr_t c);
  void *a, *b;
  intptr_t c;
  void (*release)(void* a); /* drops the reference post() took on a */
  struct job* next;
} job;

struct pa_threaded_mainloop {
  pthread_mutex_t mx;
  pthread_cond_t cond, accept;
  pthread_t th;
  int running, started, dead; /* dead: freed by the client, kept so late calls stay safe */
  int stopped;
  job *head, *tail;
  pa_mainloop_api api;
  struct pa_stream* streams[8];
};

/* Release a detached job list without invoking j->fn (guest callbacks): the
 * mainloop is stopped or freed, so only the reference post() took is dropped. */
static void release_jobs(job* j) {
  while (j) {
    job* next = j->next;
    if (j->release) j->release(j->a);
    free(j);
    j = next;
  }
}
/* Queue a callback for the mainloop thread. Takes the (recursive) loop lock itself:
 * clients don't always hold it, and an unlocked append raced the loop thread
 * (crash on the PS5 when Soloist tore its stream down). */
static void post_ref(pa_threaded_mainloop* m, void (*fn)(void*, void*, intptr_t), void* a, void* b, intptr_t c,
                     void (*release)(void*)) {
  job* j = calloc(1, sizeof *j);
  if (!j) {
    if (release) release(a);
    return;
  }
  j->fn = fn, j->a = a, j->b = b, j->c = c, j->release = release;
  pthread_mutex_lock(&m->mx);
  if (m->dead || m->stopped) { /* loop stopped/freed but objects still torn down: drop the job */
    pthread_mutex_unlock(&m->mx);
    free(j);
    if (release) release(a);
    return;
  }
  if (m->tail) m->tail->next = j; else m->head = j;
  m->tail = j;
  pthread_mutex_unlock(&m->mx);
}

/* ------------------------------------------------------------------ operation */
struct pa_operation {
  int refs;
};
static pa_operation* op_new(void) {
  pa_operation* o = calloc(1, sizeof *o);
  o->refs = 1;
  return o;
}
API pa_operation_state_t pa_operation_get_state(const pa_operation* o) { (void)o; return PA_OPERATION_DONE; }
API void pa_operation_unref(pa_operation* o) { if (o && --o->refs == 0) free(o); }

/* ------------------------------------------------------------------ context */
struct pa_context {
  int refs;
  pa_threaded_mainloop* ml;
  pa_context_state_t state;
  pa_context_notify_cb_t state_cb;
  void* state_ud;
  pa_context_subscribe_cb_t sub_cb;
  void* sub_ud;
  pa_cvolume vol;  /* the single sink input's volume */
};

static void ctx_set_state(void* a, void* b, intptr_t st) {
  (void)b;
  pa_context* c = a;
  c->state = (pa_context_state_t)st;
  lg("context state -> %d", (int)st);
  if (c->state_cb) CALL2(c->state_cb, c, c->state_ud);
}

/* ------------------------------------------------------------------ stream */
struct pa_stream {
  int refs;
  pa_context* ctx;
  pa_sample_spec ss;
  size_t frame;
  pa_stream_state_t state;
  pa_stream_notify_cb_t state_cb, started_cb, underflow_cb;
  void *state_ud, *started_ud, *underflow_ud;
  int corked, started, out_fd, out_unix, out_tcp;
  pthread_mutex_t out_mx; /* guards out_fd/out_tcp/out_unix/disconnected during stream_output */
  int disconnected;
  double out_retry;
  char out_path[108];
  uint64_t written, played;     /* frames at the client rate */
  uint64_t target;              /* buffered frames we accept (latency) */
  double clock_t0;              /* real time of the last clock update */
  double play_pos;              /* fractional frames played */
  double rs_pos;                /* resampler phase */
  int16_t rs_last[2];
  pa_timing_info ti;
  int16_t* obuf;                /* stream_output's 48 kHz buffer, grown as needed (no malloc per write) */
  size_t obuf_frames;
  int flush_pending;            /* pa_stream_flush seen: a FLUSH frame goes out before the next audio */
};


/* Jobs that refer to a stream/context keep it alive until they have run. */
API void pa_stream_unref(pa_stream* s);
API void pa_context_unref(pa_context* c);
static void stream_release(void* a) { pa_stream_unref((pa_stream*)a); }
static void ctx_release(void* a) { pa_context_unref((pa_context*)a); }
#define post_stream(s, fn, b, c) \
  (__atomic_add_fetch(&(s)->refs, 1, __ATOMIC_ACQ_REL), post_ref((s)->ctx->ml, fn, s, b, c, stream_release))
#define post_ctx(cx, fn, b, c) \
  (__atomic_add_fetch(&(cx)->refs, 1, __ATOMIC_ACQ_REL), post_ref((cx)->ml, fn, cx, b, c, ctx_release))

static size_t sample_bytes(pa_sample_format_t f) {
  switch (f) {
    case PA_SAMPLE_U8: case PA_SAMPLE_ALAW: case PA_SAMPLE_ULAW: return 1;
    case PA_SAMPLE_S16LE: case PA_SAMPLE_S16BE: return 2;
    case PA_SAMPLE_S24LE: case PA_SAMPLE_S24BE: return 3;
    default: return 4;
  }
}

static void stream_notify(void* a, void* cb, intptr_t ud);

/* Advance the virtual sound card's play position with real time. */
static void stream_clock(pa_stream* s) {
  const double t = now_s();
  if (s->started && !s->corked) {
    s->play_pos += (t - s->clock_t0) * s->ss.rate;
    if (s->play_pos > (double)s->written) {
      if (s->played < s->written && s->underflow_cb) {
        lg("underflow");
        post_stream(s, stream_notify, (void*)s->underflow_cb, (intptr_t)s->underflow_ud);
      }
      s->play_pos = (double)s->written;
    }
    s->played = (uint64_t)s->play_pos;
  }
  s->clock_t0 = t;
}

static void stream_set_state(void* a, void* b, intptr_t st) {
  (void)b;
  pa_stream* s = a;
  s->state = (pa_stream_state_t)st;
  lg("stream state -> %d", (int)st);
  if (s->state_cb) CALL2(s->state_cb, s, s->state_ud);
}
static void stream_notify(void* a, void* cb, intptr_t ud) {
  if (cb) CALL2(cb, a, ud);
}
static void op_success_stream(void* a, void* cb, intptr_t ud) {
  if (cb) CALL3(cb, a, 1, ud);
}
static void op_success_ctx(void* a, void* cb, intptr_t ud) {
  if (cb) CALL3(cb, a, 1, ud);
}

/* Convert one client chunk to s16 stereo 48 kHz and write it out. */
static float sample_at(const pa_stream* s, const uint8_t* p, unsigned ch) {
  const uint8_t* q = p + ch * sample_bytes(s->ss.format);
  switch (s->ss.format) {
    case PA_SAMPLE_S16LE: { int16_t v; memcpy(&v, q, 2); return v / 32768.0f; }
    case PA_SAMPLE_FLOAT32LE: { float v; memcpy(&v, q, 4); return v; }
    case PA_SAMPLE_S32LE: { int32_t v; memcpy(&v, q, 4); return v / 2147483648.0f; }
    case PA_SAMPLE_S24_32LE: { int32_t v; memcpy(&v, q, 4); return (v << 8) / 2147483648.0f; }
    default: return 0;
  }
}
static int16_t to16(float v) {
  v *= 32767.0f;
  if (v > 32767.0f) v = 32767.0f;
  if (v < -32768.0f) v = -32768.0f;
  return (int16_t)lrintf(v);
}
/* Bounded TCP connect: never block the writing (guest) thread unboundedly. */
static int tcp_connect_bounded(const struct sockaddr_in* a, double timeout_s) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  const int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  const int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    close(fd);
    return -1;
  }
  if (connect(fd, (const struct sockaddr*)a, sizeof *a) == 0) return fd;
  if (errno != EINPROGRESS) {
    close(fd);
    return -1;
  }
  const double deadline = now_s() + timeout_s;
  for (;;) {
    if (now_s() >= deadline) {
      close(fd);
      return -1;
    }
    struct pollfd pfd = {fd, POLLOUT, 0};
    const int timeout_ms = (int)((deadline - now_s()) * 1000.0);
    if (timeout_ms <= 0) {
      close(fd);
      return -1;
    }
    const int r = poll(&pfd, 1, timeout_ms);
    if (r < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -1;
    }
    if (r == 0) {
      close(fd);
      return -1;
    }
    if (pfd.revents & POLLNVAL) {
      close(fd);
      return -1;
    }
    int err = 0;
    socklen_t elen = sizeof err;
    if ((pfd.revents & POLLOUT) && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) return fd;
    close(fd);
    return -1;
  }
}

/* Send all bytes before deadline on a non-blocking socket; -1 on failure/timeout
 * (the caller then closes the fd: a partial frame must never be left behind). */
static int tcp_send_all_bounded(int fd, const uint8_t* p, size_t n, double deadline) {
  while (n > 0) {
    const ssize_t w = send(fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (w > 0) {
      p += (size_t)w;
      n -= (size_t)w;
      continue;
    }
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      const int timeout_ms = (int)((deadline - now_s()) * 1000.0);
      if (timeout_ms <= 0) return -1;
      struct pollfd pfd = {fd, POLLOUT, 0};
      const int r = poll(&pfd, 1, timeout_ms);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return -1;
      if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
      continue;
    }
    return -1;
  }
  return 0;
}

static void stream_output(pa_stream* s, const uint8_t* data, size_t frames) {
  pthread_mutex_lock(&s->out_mx);
  if (s->disconnected) {
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  if (frames == 0) {
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  if (s->out_fd < 0 && s->out_tcp && now_s() >= s->out_retry) {
    s->out_retry = now_s() + 1.0;
    char host[sizeof s->out_path];
    snprintf(host, sizeof host, "%s", s->out_path);
    char* colon = strrchr(host, ':');
    if (colon) {
      *colon = 0;
      const int port = atoi(colon + 1);
      struct sockaddr_in a;
      memset(&a, 0, sizeof a);
      a.sin_family = AF_INET;
      if (port > 0 && port <= 65535 && inet_pton(AF_INET, host, &a.sin_addr) == 1) {
        a.sin_port = htons((uint16_t)port);
        const int fd = tcp_connect_bounded(&a, 0.25);
        if (fd >= 0) {
          s->out_fd = fd;
          lg("output connected: tcp %s", s->out_path);
        }
      }
    }
  }
  if (s->out_fd < 0 && s->out_unix && now_s() >= s->out_retry) {
    s->out_retry = now_s() + 1.0;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path, s->out_path, sizeof a.sun_path - 1);
    if (fd >= 0 && connect(fd, (struct sockaddr*)&a, sizeof a) == 0) {
      s->out_fd = fd;
      lg("output connected: %s", s->out_path);
    } else if (fd >= 0) {
      close(fd);
    }
  }
  if (s->out_fd < 0) {
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  static int fixed = -1;
  if (fixed < 0) {
    const char* e = getenv("SR_PULSE_VOLUME");
    fixed = e && (slx_streq(e, "fixed") || slx_streq(e, "100"));
  }
  float gain = 1.0f;
  if (!fixed) {
    const pa_volume_t v = pa_cvolume_avg(&s->ctx->vol);
    gain = (float)v / PA_VOLUME_NORM;
    gain = gain * gain * gain; /* PulseAudio volumes are cubic */
  }
  const unsigned nch = s->ss.channels;
  const size_t need = frames * OUT_RATE / s->ss.rate + 4;
  if (need > s->obuf_frames) {
    int16_t* nb = realloc(s->obuf, need * 4);
    if (!nb) {
      pthread_mutex_unlock(&s->out_mx);
      return;
    }
    s->obuf = nb, s->obuf_frames = need;
  }
  int16_t* out = s->obuf;
  size_t n = 0;
  const double step = (double)s->ss.rate / OUT_RATE;
  for (size_t i = 0; i < frames; ++i) {
    const uint8_t* fp = data + i * s->frame;
    int16_t cur[2];
    cur[0] = to16(sample_at(s, fp, 0) * gain);
    cur[1] = nch > 1 ? to16(sample_at(s, fp, 1) * gain) : cur[0];
    if (s->ss.rate == OUT_RATE) {
      out[n * 2] = cur[0], out[n * 2 + 1] = cur[1], ++n;
      continue;
    }
    /* linear interpolation between the previous and this input frame */
    while (s->rs_pos < 1.0) {
      const double f = s->rs_pos;
      out[n * 2] = (int16_t)(s->rs_last[0] + (cur[0] - s->rs_last[0]) * f);
      out[n * 2 + 1] = (int16_t)(s->rs_last[1] + (cur[1] - s->rs_last[1]) * f);
      ++n;
      s->rs_pos += step;
    }
    s->rs_pos -= 1.0;
    s->rs_last[0] = cur[0], s->rs_last[1] = cur[1];
  }
  const uint8_t* p = (const uint8_t*)out;
  size_t left = n * 4;
  /* Soloist flushed (a skip, a seek): the radio drops the old audio it still holds, right before
   * the new audio. Sent from here, the writing thread, so frames never interleave. */
  if (s->out_tcp && __atomic_exchange_n(&s->flush_pending, 0, __ATOMIC_ACQ_REL)) {
    static const uint8_t fl[5] = {4, 0, 0, 0, 0};
    /* bounded: on failure/timeout close at once, never leave a partial frame */
    if (tcp_send_all_bounded(s->out_fd, fl, 5, now_s() + 0.25) != 0) {
      lg("output disconnected");
      close(s->out_fd);
      s->out_fd = -1;
      pthread_mutex_unlock(&s->out_mx);
      return;
    }
  }
  if (s->out_tcp && left) { /* frame header: type 1 (PCM), little-endian length */
    uint8_t hdr[5] = {1, (uint8_t)left, (uint8_t)(left >> 8), (uint8_t)(left >> 16), (uint8_t)(left >> 24)};
    if (tcp_send_all_bounded(s->out_fd, hdr, 5, now_s() + 0.25) != 0) {
      lg("output disconnected");
      close(s->out_fd);
      s->out_fd = -1;
      pthread_mutex_unlock(&s->out_mx);
      return;
    }
  }
  if (s->out_tcp) {
    if (left && tcp_send_all_bounded(s->out_fd, p, left, now_s() + 0.25) != 0) {
      lg("output disconnected");
      close(s->out_fd);
      s->out_fd = -1;
    }
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  while (left) {
    ssize_t w = s->out_unix ? send(s->out_fd, p, left, MSG_NOSIGNAL | MSG_DONTWAIT) : write(s->out_fd, p, left);
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break; /* reader slow: drop, never block */
    if (w <= 0) {
      if (s->out_unix) {
        lg("output disconnected");
        close(s->out_fd);
        s->out_fd = -1;
      }
      break;
    }
    p += w, left -= (size_t)w;
  }
  pthread_mutex_unlock(&s->out_mx);
}

/* ------------------------------------------------------------------ mainloop thread */
static void* loop_main(void* arg) {
  pa_threaded_mainloop* m = arg;
  pthread_mutex_lock(&m->mx);
  while (m->running) {
    while (m->head) {
      job* j = m->head;
      m->head = j->next;
      if (!m->head) m->tail = NULL;
      if (j->fn) j->fn(j->a, j->b, j->c);
      if (j->release) j->release(j->a);
      free(j);
    }
    for (int i = 0; i < 8; ++i)
      if (m->streams[i]) stream_clock(m->streams[i]);
    pthread_cond_broadcast(&m->cond); /* writable space may have grown */
    pthread_mutex_unlock(&m->mx);
    usleep(5000);
    pthread_mutex_lock(&m->mx);
  }
  pthread_mutex_unlock(&m->mx);
  return NULL;
}

static void api_unimpl(void) { lg("UNIMPLEMENTED mainloop api call"); }

API pa_threaded_mainloop* pa_threaded_mainloop_new(void) {
  pa_threaded_mainloop* m = calloc(1, sizeof *m);
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutex_init(&m->mx, &a);
  pthread_cond_init(&m->cond, NULL);
  pthread_cond_init(&m->accept, NULL);
  m->api.userdata = m;
  /* Clients normally only pass the api to pa_context_new; trap anything else loudly. */
  void** fp = (void**)&m->api.io_new;
#ifdef SLX_BUILTIN
  void* trap = slx_stub_for("pa_mainloop_api_unimplemented", (void*)api_unimpl);
#else
  void* trap = (void*)api_unimpl;
#endif
  for (void** e = fp; e < (void**)(&m->api + 1); ++e) *e = trap;
  lg("threaded_mainloop_new");
  return m;
}
API int pa_threaded_mainloop_start(pa_threaded_mainloop* m) {
  pthread_mutex_lock(&m->mx);
  m->running = 1;
  m->stopped = 0;
  m->started = 1;
  pthread_mutex_unlock(&m->mx);
  lg("threaded_mainloop_start");
  if (pthread_create(&m->th, NULL, loop_main, m) != 0) {
    pthread_mutex_lock(&m->mx);
    m->running = 0;
    m->started = 0;
    pthread_mutex_unlock(&m->mx);
    return -1;
  }
  return 0;
}
API void pa_threaded_mainloop_stop(pa_threaded_mainloop* m) {
  pthread_mutex_lock(&m->mx);
  m->stopped = 1;
  if (!m->started) {
    job* leftover = m->head;
    m->head = m->tail = NULL;
    pthread_mutex_unlock(&m->mx);
    release_jobs(leftover);
    return;
  }
  m->running = 0;
  m->started = 0;
  pthread_mutex_unlock(&m->mx);
  pthread_join(m->th, NULL);
  pthread_mutex_lock(&m->mx);
  job* leftover = m->head;
  m->head = m->tail = NULL;
  pthread_mutex_unlock(&m->mx);
  release_jobs(leftover);
}
API void pa_threaded_mainloop_free(pa_threaded_mainloop* m) {
  if (!m) return;
  pa_threaded_mainloop_stop(m);
  /* Soloist can still disconnect/unref its stream after this (real libpulse tolerates
   * it): keep the memory and its mutex valid instead of freeing (crash on the PS5). */
  pthread_mutex_lock(&m->mx);
  m->dead = 1;
  m->stopped = 1;
  job* leftover = m->head;
  m->head = m->tail = NULL;
  pthread_mutex_unlock(&m->mx);
  release_jobs(leftover);
}
API void pa_threaded_mainloop_lock(pa_threaded_mainloop* m) { pthread_mutex_lock(&m->mx); }
API void pa_threaded_mainloop_unlock(pa_threaded_mainloop* m) { pthread_mutex_unlock(&m->mx); }
API void pa_threaded_mainloop_wait(pa_threaded_mainloop* m) { pthread_cond_wait(&m->cond, &m->mx); }
API void pa_threaded_mainloop_signal(pa_threaded_mainloop* m, int wait_for_accept) {
  (void)wait_for_accept;
  pthread_cond_broadcast(&m->cond);
}
API pa_mainloop_api* pa_threaded_mainloop_get_api(pa_threaded_mainloop* m) { return &m->api; }

/* ------------------------------------------------------------------ context API */
API pa_context* pa_context_new(pa_mainloop_api* api, const char* name) {
  pa_context* c = calloc(1, sizeof *c);
  c->refs = 1;
  c->ml = api ? (pa_threaded_mainloop*)api->userdata : NULL;
  c->state = PA_CONTEXT_UNCONNECTED;
  pa_cvolume_set(&c->vol, 2, PA_VOLUME_NORM);
  lg("context_new(%s)", name ? name : "");
  return c;
}
API void pa_context_unref(pa_context* c) { if (c && __atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) free(c); }
API void pa_context_set_state_callback(pa_context* c, pa_context_notify_cb_t cb, void* ud) {
  c->state_cb = cb, c->state_ud = ud;
}
API int pa_context_connect(pa_context* c, const char* server, pa_context_flags_t flags, const pa_spawn_api* api) {
  (void)api;
  lg("context_connect(server=%s, flags=%d)", server ? server : "default", (int)flags);
  /* like libpulse: CONNECTING is entered synchronously, the rest from the loop */
  ctx_set_state(c, NULL, PA_CONTEXT_CONNECTING);
  post_ctx(c, ctx_set_state, NULL, PA_CONTEXT_AUTHORIZING);
  post_ctx(c, ctx_set_state, NULL, PA_CONTEXT_SETTING_NAME);
  post_ctx(c, ctx_set_state, NULL, PA_CONTEXT_READY);
  return 0;
}
API void pa_context_disconnect(pa_context* c) {
  lg("context_disconnect (state was %d)", (int)c->state);
  c->state = PA_CONTEXT_TERMINATED;
}
API pa_context_state_t pa_context_get_state(const pa_context* c) { return c->state; }
API int pa_context_errno(const pa_context* c) { (void)c; return PA_OK; }
API void pa_context_set_subscribe_callback(pa_context* c, pa_context_subscribe_cb_t cb, void* ud) {
  c->sub_cb = cb, c->sub_ud = ud;
}
API pa_operation* pa_context_subscribe(pa_context* c, pa_subscription_mask_t m, pa_context_success_cb_t cb, void* ud) {
  lg("context_subscribe(mask=%x)", (unsigned)m);
  post_ctx(c, op_success_ctx, (void*)cb, (intptr_t)ud);
  return op_new();
}

typedef struct { pa_context* c; pa_sink_input_info_cb_t cb; void* ud; uint32_t idx; } sii_req;
static void sii_release(void* a) {
  sii_req* r = (sii_req*)a;
  pa_context_unref(r->c);
  free(r);
}
static void sink_input_reply(void* a, void* b, intptr_t c_) {
  (void)b, (void)c_;
  sii_req* r = a;
  pa_sink_input_info i;
  memset(&i, 0, sizeof i);
  i.index = r->idx;
  i.name = "playback";
  i.owner_module = PA_INVALID_INDEX;
  i.client = 0;
  i.sink = 0;
  i.sample_spec.format = PA_SAMPLE_S16LE;
  i.sample_spec.rate = OUT_RATE;
  i.sample_spec.channels = 2;
  pa_channel_map_init_stereo(&i.channel_map);
  i.volume = r->c->vol;
  i.has_volume = 1;
  i.volume_writable = 1;
  i.driver = "fakepulse";
  if (r->cb) {
    CALL4(r->cb, r->c, &i, 0, r->ud);
    CALL4(r->cb, r->c, NULL, 1, r->ud);
  }
}
API pa_operation* pa_context_get_sink_input_info(pa_context* c, uint32_t idx, pa_sink_input_info_cb_t cb, void* ud) {
  sii_req* r = calloc(1, sizeof *r);
  r->c = c, r->cb = cb, r->ud = ud, r->idx = idx;
  __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
  post_ref(c->ml, sink_input_reply, r, NULL, 0, sii_release);
  return op_new();
}
static void notify_volume_change(void* a, void* b, intptr_t idx) {
  (void)b;
  pa_context* c = a;
  if (c->sub_cb)
    CALL4(c->sub_cb, c, PA_SUBSCRIPTION_EVENT_SINK_INPUT | PA_SUBSCRIPTION_EVENT_CHANGE, (uint32_t)idx, c->sub_ud);
}
API pa_operation* pa_context_set_sink_input_volume(pa_context* c, uint32_t idx, const pa_cvolume* v,
                                                   pa_context_success_cb_t cb, void* ud) {
  if (v) c->vol = *v;
  lg("set_sink_input_volume(%u) -> %u/%u", idx, (unsigned)pa_cvolume_avg(&c->vol), (unsigned)PA_VOLUME_NORM);
  post_ctx(c, op_success_ctx, (void*)cb, (intptr_t)ud);
  post_ctx(c, notify_volume_change, NULL, idx);
  return op_new();
}

/* ------------------------------------------------------------------ stream API */
API pa_stream* pa_stream_new_with_proplist(pa_context* c, const char* name, const pa_sample_spec* ss,
                                           const pa_channel_map* map, pa_proplist* p) {
  (void)map, (void)p;
  pa_stream* s = calloc(1, sizeof *s);
  s->refs = 1;
  s->ctx = c;
  /* Like libpulse, a stream holds a reference on its context: Soloist unrefs the
   * context before the stream when it releases audio after a long pause, and the
   * stream's teardown still needs ctx->ml (crash on the PS5, 2026-12-08). */
  __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
  s->ss = *ss;
  s->frame = sample_bytes(ss->format) * ss->channels;
  s->state = PA_STREAM_UNCONNECTED;
  s->out_fd = -1;
  pthread_mutex_init(&s->out_mx, NULL);
  s->rs_pos = 0.0;
  lg("stream_new(%s): format %d, %u Hz, %u ch", name ? name : "", (int)ss->format, ss->rate, ss->channels);
  pthread_mutex_lock(&c->ml->mx);
  for (int i = 0; i < 8; ++i)
    if (!c->ml->streams[i]) { c->ml->streams[i] = s; break; }
  pthread_mutex_unlock(&c->ml->mx);
  return s;
}
API pa_stream* pa_stream_new(pa_context* c, const char* name, const pa_sample_spec* ss, const pa_channel_map* map) {
  return pa_stream_new_with_proplist(c, name, ss, map, NULL);
}
API void pa_stream_unref(pa_stream* s) {
  if (!s || __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL)) return;
  pa_threaded_mainloop* m = s->ctx->ml;
  pthread_mutex_lock(&m->mx); /* the loop thread walks this list every tick */
  for (int i = 0; i < 8; ++i)
    if (m->streams[i] == s) m->streams[i] = NULL;
  pthread_mutex_unlock(&m->mx);
  pthread_mutex_lock(&s->out_mx);
  if (s->out_fd >= 0) close(s->out_fd);
  s->out_fd = -1;
  pthread_mutex_unlock(&s->out_mx);
  pthread_mutex_destroy(&s->out_mx);
  pa_context* c = s->ctx;
  free(s->obuf);
  free(s);
  pa_context_unref(c);
}
API void pa_stream_set_state_callback(pa_stream* s, pa_stream_notify_cb_t cb, void* ud) { s->state_cb = cb, s->state_ud = ud; }
API void pa_stream_set_started_callback(pa_stream* s, pa_stream_notify_cb_t cb, void* ud) { s->started_cb = cb, s->started_ud = ud; }
API void pa_stream_set_underflow_callback(pa_stream* s, pa_stream_notify_cb_t cb, void* ud) { s->underflow_cb = cb, s->underflow_ud = ud; }
API int pa_stream_connect_playback(pa_stream* s, const char* dev, const pa_buffer_attr* attr, pa_stream_flags_t flags,
                                   const pa_cvolume* vol, pa_stream* sync) {
  (void)dev, (void)sync;
  const char* path = getenv("SR_PULSE_OUT");
  pthread_mutex_lock(&s->out_mx);
  if (s->out_fd >= 0) {
    close(s->out_fd);
    s->out_fd = -1;
  }
  s->disconnected = 0;
  s->out_tcp = 0;
  s->out_unix = 0;
  if (path && !strncmp(path, "tcp:", 4)) {
    s->out_tcp = 1;
    snprintf(s->out_path, sizeof s->out_path, "%s", path + 4);
  } else if (path && !strncmp(path, "unix:", 5)) {
    s->out_unix = 1;
    snprintf(s->out_path, sizeof s->out_path, "%s", path + 5);
  } else if (path) {
    s->out_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  }
  const int logged_fd = s->out_fd;
  pthread_mutex_unlock(&s->out_mx);
  if (vol) s->ctx->vol = *vol;
  s->corked = (flags & PA_STREAM_START_CORKED) != 0;
  s->target = attr && attr->tlength != (uint32_t)-1 ? attr->tlength / s->frame : s->ss.rate / 5; /* 200 ms */
  if (s->target < s->ss.rate / 50) s->target = s->ss.rate / 50;
  s->clock_t0 = now_s();
  lg("connect_playback(dev=%s, flags=%x, tlength=%d) -> buffer %llu frames, out=%s fd %d", dev ? dev : "default",
     (unsigned)flags, attr ? (int)attr->tlength : -1, (unsigned long long)s->target, path ? path : "-", logged_fd);
  stream_set_state(s, NULL, PA_STREAM_CREATING);
  post_stream(s, stream_set_state, NULL, PA_STREAM_READY);
  return 0;
}
API int pa_stream_disconnect(pa_stream* s) {
  lg("stream_disconnect");
  pthread_mutex_lock(&s->out_mx);
  s->disconnected = 1;
  if (s->out_fd >= 0) {
    close(s->out_fd);
    s->out_fd = -1;
  }
  pthread_mutex_unlock(&s->out_mx);
  post_stream(s, stream_set_state, NULL, PA_STREAM_TERMINATED);
  return 0;
}
API pa_stream_state_t pa_stream_get_state(const pa_stream* s) { return s->state; }
API uint32_t pa_stream_get_index(const pa_stream* s) { (void)s; return 1; }
API size_t pa_stream_writable_size(const pa_stream* s) {
  pa_stream* m = (pa_stream*)s;
  stream_clock(m);
  const uint64_t buffered = m->written - m->played;
  return buffered >= m->target ? 0 : (size_t)(m->target - buffered) * m->frame;
}
API int pa_stream_write(pa_stream* s, const void* data, size_t n, pa_free_cb_t free_cb, int64_t offset,
                        pa_seek_mode_t seek) {
  (void)offset, (void)seek;
  const size_t frames = n / s->frame;
  stream_clock(s);
  stream_output(s, data, frames);
  s->written += frames;
  if (!s->started) {
    s->started = 1;
    s->play_pos = (double)s->played;
    s->clock_t0 = now_s();
    post_stream(s, stream_notify, (void*)s->started_cb, (intptr_t)s->started_ud);
  }
  if (free_cb) CALL1(free_cb, data);
  return 0;
}
API pa_operation* pa_stream_cork(pa_stream* s, int b, pa_stream_success_cb_t cb, void* ud) {
  stream_clock(s);
  s->corked = b;
  lg("cork(%d)", b);
  post_stream(s, op_success_stream, (void*)cb, (intptr_t)ud);
  return op_new();
}
API int pa_stream_is_corked(const pa_stream* s) { return s->corked; }
API pa_operation* pa_stream_flush(pa_stream* s, pa_stream_success_cb_t cb, void* ud) {
  stream_clock(s);
  s->written = s->played;
  s->play_pos = (double)s->played;
  __atomic_store_n(&s->flush_pending, 1, __ATOMIC_RELEASE);
  lg("flush");
  post_stream(s, op_success_stream, (void*)cb, (intptr_t)ud);
  return op_new();
}
API pa_operation* pa_stream_update_timing_info(pa_stream* s, pa_stream_success_cb_t cb, void* ud) {
  post_stream(s, op_success_stream, (void*)cb, (intptr_t)ud);
  return op_new();
}
API const pa_timing_info* pa_stream_get_timing_info(pa_stream* s) {
  stream_clock(s);
  memset(&s->ti, 0, sizeof s->ti);
  gettimeofday(&s->ti.timestamp, NULL);
  s->ti.synchronized_clocks = 1;
  s->ti.sink_usec = (pa_usec_t)((s->written - s->played) * 1000000ull / s->ss.rate);
  s->ti.playing = s->started && !s->corked;
  s->ti.write_index = (int64_t)(s->written * s->frame);
  s->ti.read_index = (int64_t)(s->played * s->frame);
  return &s->ti;
}

/* ------------------------------------------------------------------ helpers */
API pa_proplist* pa_proplist_new(void) { return (pa_proplist*)calloc(1, 16); }
API void pa_proplist_free(pa_proplist* p) { free(p); }
API int pa_proplist_sets(pa_proplist* p, const char* k, const char* v) {
  (void)p;
  lg("proplist %s=%s", k, v);
  return 0;
}
API pa_cvolume* pa_cvolume_set(pa_cvolume* a, unsigned channels, pa_volume_t v) {
  if (channels > PA_CHANNELS_MAX) channels = PA_CHANNELS_MAX;
  a->channels = (uint8_t)channels;
  for (unsigned i = 0; i < channels; ++i) a->values[i] = v;
  return a;
}
API pa_volume_t pa_cvolume_avg(const pa_cvolume* a) {
  if (!a || !a->channels) return PA_VOLUME_NORM;
  uint64_t sum = 0;
  for (unsigned i = 0; i < a->channels; ++i) sum += a->values[i];
  return (pa_volume_t)(sum / a->channels);
}
API pa_channel_map* pa_channel_map_init_stereo(pa_channel_map* m) {
  m->channels = 2;
  m->map[0] = PA_CHANNEL_POSITION_FRONT_LEFT;
  m->map[1] = PA_CHANNEL_POSITION_FRONT_RIGHT;
  return m;
}
API size_t pa_usec_to_bytes(pa_usec_t t, const pa_sample_spec* spec) {
  return (size_t)(t * spec->rate / 1000000ull) * sample_bytes(spec->format) * spec->channels;
}
API struct timeval* pa_gettimeofday(struct timeval* tv) {
  gettimeofday(tv, NULL);
  return tv;
}
API pa_usec_t pa_timeval_diff(const struct timeval* a, const struct timeval* b) {
  int64_t d = ((int64_t)a->tv_sec - b->tv_sec) * 1000000 + ((int64_t)a->tv_usec - b->tv_usec);
  return (pa_usec_t)(d < 0 ? -d : d);
}
API const char* pa_strerror(int error) { return error ? "fakepulse error" : "OK"; }

#ifdef SLX_BUILTIN
/* dlsym(libpulse handle, name) inside slx: our pa_* functions, exported by the loader */
void* slx_pulse_symbol(const char* name) {
  static const struct { const char* n; void* f; } tab[] = {
    {"pa_operation_get_state", (void*)pa_operation_get_state},
    {"pa_operation_unref", (void*)pa_operation_unref},
    {"pa_threaded_mainloop_new", (void*)pa_threaded_mainloop_new},
    {"pa_threaded_mainloop_start", (void*)pa_threaded_mainloop_start},
    {"pa_threaded_mainloop_stop", (void*)pa_threaded_mainloop_stop},
    {"pa_threaded_mainloop_free", (void*)pa_threaded_mainloop_free},
    {"pa_threaded_mainloop_lock", (void*)pa_threaded_mainloop_lock},
    {"pa_threaded_mainloop_unlock", (void*)pa_threaded_mainloop_unlock},
    {"pa_threaded_mainloop_wait", (void*)pa_threaded_mainloop_wait},
    {"pa_threaded_mainloop_signal", (void*)pa_threaded_mainloop_signal},
    {"pa_threaded_mainloop_get_api", (void*)pa_threaded_mainloop_get_api},
    {"pa_context_new", (void*)pa_context_new},
    {"pa_context_unref", (void*)pa_context_unref},
    {"pa_context_set_state_callback", (void*)pa_context_set_state_callback},
    {"pa_context_connect", (void*)pa_context_connect},
    {"pa_context_disconnect", (void*)pa_context_disconnect},
    {"pa_context_get_state", (void*)pa_context_get_state},
    {"pa_context_errno", (void*)pa_context_errno},
    {"pa_context_set_subscribe_callback", (void*)pa_context_set_subscribe_callback},
    {"pa_context_subscribe", (void*)pa_context_subscribe},
    {"pa_context_get_sink_input_info", (void*)pa_context_get_sink_input_info},
    {"pa_context_set_sink_input_volume", (void*)pa_context_set_sink_input_volume},
    {"pa_stream_new_with_proplist", (void*)pa_stream_new_with_proplist},
    {"pa_stream_new", (void*)pa_stream_new},
    {"pa_stream_unref", (void*)pa_stream_unref},
    {"pa_stream_set_state_callback", (void*)pa_stream_set_state_callback},
    {"pa_stream_set_started_callback", (void*)pa_stream_set_started_callback},
    {"pa_stream_set_underflow_callback", (void*)pa_stream_set_underflow_callback},
    {"pa_stream_connect_playback", (void*)pa_stream_connect_playback},
    {"pa_stream_disconnect", (void*)pa_stream_disconnect},
    {"pa_stream_get_state", (void*)pa_stream_get_state},
    {"pa_stream_get_index", (void*)pa_stream_get_index},
    {"pa_stream_writable_size", (void*)pa_stream_writable_size},
    {"pa_stream_write", (void*)pa_stream_write},
    {"pa_stream_cork", (void*)pa_stream_cork},
    {"pa_stream_is_corked", (void*)pa_stream_is_corked},
    {"pa_stream_flush", (void*)pa_stream_flush},
    {"pa_stream_update_timing_info", (void*)pa_stream_update_timing_info},
    {"pa_stream_get_timing_info", (void*)pa_stream_get_timing_info},
    {"pa_proplist_new", (void*)pa_proplist_new},
    {"pa_proplist_free", (void*)pa_proplist_free},
    {"pa_proplist_sets", (void*)pa_proplist_sets},
    {"pa_cvolume_set", (void*)pa_cvolume_set},
    {"pa_cvolume_avg", (void*)pa_cvolume_avg},
    {"pa_channel_map_init_stereo", (void*)pa_channel_map_init_stereo},
    {"pa_usec_to_bytes", (void*)pa_usec_to_bytes},
    {"pa_gettimeofday", (void*)pa_gettimeofday},
    {"pa_timeval_diff", (void*)pa_timeval_diff},
    {"pa_strerror", (void*)pa_strerror},
  };
  for (size_t i = 0; i < sizeof tab / sizeof tab[0]; ++i)
    if (slx_streq(tab[i].n, name)) return tab[i].f;
  return 0;
}
#endif
