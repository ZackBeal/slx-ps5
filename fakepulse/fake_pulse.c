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
 *   SR_PULSE_SIGNAL_MS=ms  minimum interval between AUDIO_SIGNAL (type 6) telemetry
 *                        frames, default 500 ms (0 = after every PCM frame; tests)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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
#include <sys/mman.h>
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
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
/* One absolute monotonic deadline covers a whole TCP frame (header, payload, signal). */
#define FRAME_SEND_BUDGET_NS (250ull * 1000000ull)
#define CONNECT_TIMEOUT_NS (100ull * 1000000ull)
#define JOB_QUEUE_DISPOSABLE_CAP 256

#ifndef SLX_BUILTIN
/* Standalone fakepulse test build: no slx.h, so provide a local equality check. */
static inline int slx_streq(const char* a, const char* b) {
  while (*a && *a == *b) { ++a; ++b; }
  return (unsigned char)*a == (unsigned char)*b;
}
#endif

#ifdef SLX_BUILTIN
/* Built into the slx loader: callbacks are guest code and must run with the
 * guest's %fs (see port/slx). The mainloop thread owns one TCB, created once
 * in loop_main; cb_tcb never allocates, and a missing TCB skips the callback. */
#include "slx.h"
static void* cb_tcb(void) { return slx_cur(); }
static void cb_no_tcb_log(void);
void slx_run_thread_dtors(void); /* port/slx/shims_core.c */
#define U(x) ((uint64_t)(uintptr_t)(x))
#define CALL1(f, a)                                                                                \
  do {                                                                                             \
    void* t_ = cb_tcb();                                                                           \
    if (!t_) cb_no_tcb_log();                                                                      \
    else slx_call_guest((void*)(f), t_, U(a), 0, 0, 0);                                            \
  } while (0)
#define CALL2(f, a, b)                                                                             \
  do {                                                                                             \
    void* t_ = cb_tcb();                                                                           \
    if (!t_) cb_no_tcb_log();                                                                      \
    else slx_call_guest((void*)(f), t_, U(a), U(b), 0, 0);                                         \
  } while (0)
#define CALL3(f, a, b, c)                                                                          \
  do {                                                                                             \
    void* t_ = cb_tcb();                                                                           \
    if (!t_) cb_no_tcb_log();                                                                      \
    else slx_call_guest((void*)(f), t_, U(a), U(b), U(c), 0);                                      \
  } while (0)
#define CALL4(f, a, b, c, d)                                                                       \
  do {                                                                                             \
    void* t_ = cb_tcb();                                                                           \
    if (!t_) cb_no_tcb_log();                                                                      \
    else slx_call_guest((void*)(f), t_, U(a), U(b), U(c), U(d));                                   \
  } while (0)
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
#ifdef SLX_BUILTIN
static void cb_no_tcb_log(void) {
  static int logged = 0;
  if (__atomic_exchange_n(&logged, 1, __ATOMIC_RELAXED) == 0)
    lg("guest callback skipped: no guest TCB");
}
#endif

static double now_s(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ------------------------------------------------------------------ deferred calls */
/* Callbacks run on the mainloop thread with the lock held, like real libpulse. */
typedef struct job {
  void (*fn)(void* a, void* b, intptr_t c);
  void *a, *b;
  intptr_t c;
  void (*release)(void* a); /* drops the reference post() took on a */
  int disposable;           /* may be coalesced/dropped; critical jobs are never dropped */
  struct job* next;
} job;

struct pa_threaded_mainloop {
  pthread_mutex_t mx;
  pthread_mutex_t start_mx;
  pthread_cond_t cond, accept, start_cv; /* start_cv: loop startup handshake (start_mx) */
  pthread_t th;
  int running, started, start_failed;
  int dead; /* freed by the client, kept so late calls stay safe */
  int stopped;
  uint64_t wake_seq; /* bumped on every broadcast so wait returns on signal or tick */
  job *head, *tail;
  size_t qlen;
  uint64_t dropped_notify_count;
  double notify_warn_last;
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
 * (crash on the PS5 when Soloist tore its stream down). Disposable notifications
 * are coalesced/capped; critical state and completion jobs are always enqueued. */
static int post_ref_ex(pa_threaded_mainloop* m, void (*fn)(void*, void*, intptr_t), void* a, void* b,
                       intptr_t c, void (*release)(void*), int disposable) {
  job* j = calloc(1, sizeof *j);
  if (!j) {
    if (release) release(a);
    return disposable ? 0 : -1;
  }
  j->fn = fn, j->a = a, j->b = b, j->c = c, j->release = release, j->disposable = disposable;
  if (!m) { /* no mainloop attached: drop the job (and its reference) cleanly */
    free(j);
    if (release) release(a);
    return disposable ? 0 : -1;
  }
  pthread_mutex_lock(&m->mx);
  if (m->dead || m->stopped) { /* loop stopped/freed but objects still torn down: drop the job */
    pthread_mutex_unlock(&m->mx);
    free(j);
    if (release) release(a);
    return disposable ? 0 : -1;
  }
  if (disposable) {
    int drop = m->qlen >= JOB_QUEUE_DISPOSABLE_CAP;
    if (!drop) {
      for (job* q = m->head; q; q = q->next)
        if (q->disposable && q->fn == fn && q->a == a && q->b == b && q->c == c) {
          drop = 1;
          break;
        }
    }
    if (drop) {
      m->dropped_notify_count++;
      const double now = now_s();
      if (m->notify_warn_last == 0.0 || now - m->notify_warn_last >= 1.0) {
        m->notify_warn_last = now;
        lg("dropped disposable notifications: %llu (queue %zu)", (unsigned long long)m->dropped_notify_count,
           m->qlen);
      }
      pthread_mutex_unlock(&m->mx);
      free(j);
      if (release) release(a);
      return 0;
    }
  }
  if (m->tail) m->tail->next = j; else m->head = j;
  m->tail = j;
  m->qlen++;
  pthread_mutex_unlock(&m->mx);
  return 0;
}
static int post_ref(pa_threaded_mainloop* m, void (*fn)(void*, void*, intptr_t), void* a, void* b,
                    intptr_t c, void (*release)(void*)) {
  return post_ref_ex(m, fn, a, b, c, release, 0);
}

/* ------------------------------------------------------------------ operation */
struct pa_operation {
  int refs;
};
static pa_operation* op_new(void) {
  pa_operation* o = calloc(1, sizeof *o);
  if (!o) return NULL;
  o->refs = 1;
  return o;
}
API pa_operation_state_t pa_operation_get_state(const pa_operation* o) { (void)o; return PA_OPERATION_DONE; }
API void pa_operation_unref(pa_operation* o) {
  if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) free(o);
}

/* ------------------------------------------------------------------ context */
struct pa_context {
  int refs;
  pa_threaded_mainloop* ml;
  uint32_t gen; /* bumps on connect/disconnect; stale transition jobs are skipped */
  pa_context_state_t state;
  pa_context_notify_cb_t state_cb;
  void* state_ud;
  pa_context_subscribe_cb_t sub_cb;
  void* sub_ud;
  pa_cvolume vol;  /* the single sink input's volume */
};

/* b carries the connection generation; 0 means an internal unversioned call. */
static void ctx_set_state(void* a, void* b, intptr_t st) {
  pa_context* c = a;
  const uint32_t gen = (uint32_t)(uintptr_t)b;
  if (c->state == PA_CONTEXT_TERMINATED || c->state == PA_CONTEXT_FAILED) {
    lg("context state -> %d skipped (terminal %d)", (int)st, (int)c->state);
    return;
  }
  if (gen != 0 && gen != __atomic_load_n(&c->gen, __ATOMIC_ACQUIRE)) {
    lg("context state -> %d skipped (stale gen %u != %u)", (int)st, (unsigned)gen,
       (unsigned)__atomic_load_n(&c->gen, __ATOMIC_ACQUIRE));
    return;
  }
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
  uint32_t gen; /* bumps on connect/disconnect; stale transition jobs are skipped */
  pa_stream_notify_cb_t state_cb, started_cb, underflow_cb;
  void *state_ud, *started_ud, *underflow_ud;
  int corked, started, started_sent, out_fd, out_unix, out_tcp;
  pthread_mutex_t out_mx; /* guards out_fd/out_tcp/out_unix/disconnected during stream_output */
  int disconnected;
  double out_retry;   /* monotonic seconds: next allowed reconnect attempt */
  double out_backoff; /* seconds for the next reconnect delay (1 -> 2 -> 4 -> 5 cap) */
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
  int flush_pending;            /* pa_stream_flush seen: a FLUSH frame goes out before the next audio,
                                 * or on the next silent call (frames == 0) if none follows */
  double signal_last;           /* monotonic time of the last AUDIO_SIGNAL frame */
  uint64_t silent_drops;        /* atomic: chunks dropped because the reader was slow */
};


/* Jobs that refer to a stream/context keep it alive until they have run. */
API void pa_stream_unref(pa_stream* s);
API void pa_context_unref(pa_context* c);
static void stream_release(void* a) { pa_stream_unref((pa_stream*)a); }
static void ctx_release(void* a) { pa_context_unref((pa_context*)a); }
#define post_stream_ex(s, fn, b, c, disp)                                                        \
  (__atomic_add_fetch(&(s)->refs, 1, __ATOMIC_ACQ_REL),                                          \
   post_ref_ex((s)->ctx->ml, fn, s, b, c, stream_release, (disp)))
#define post_stream(s, fn, b, c) post_stream_ex(s, fn, b, c, 0)
#define post_stream_notify(s, b, c) post_stream_ex(s, stream_notify, b, c, 1)
#define post_ctx_ex(cx, fn, b, c, disp)                                                          \
  (__atomic_add_fetch(&(cx)->refs, 1, __ATOMIC_ACQ_REL),                                         \
   post_ref_ex((cx)->ml, fn, cx, b, c, ctx_release, (disp)))
#define post_ctx(cx, fn, b, c) post_ctx_ex(cx, fn, b, c, 0)
#define post_ctx_notify(cx, fn, b, c) post_ctx_ex(cx, fn, b, c, 1)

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
  if (!s || __atomic_load_n(&s->refs, __ATOMIC_ACQUIRE) <= 0) return;
  const double t = now_s();
  if (s->started && !s->corked) {
    s->play_pos += (t - s->clock_t0) * s->ss.rate;
    if (s->play_pos > (double)s->written) {
      if (s->played < s->written && s->underflow_cb) {
        lg("underflow");
        post_stream_notify(s, (void*)s->underflow_cb, (intptr_t)s->underflow_ud);
      }
      s->play_pos = (double)s->written;
    }
    s->played = (uint64_t)s->play_pos;
  }
  s->clock_t0 = t;
}

static void stream_set_state(void* a, void* b, intptr_t st) {
  pa_stream* s = a;
  const uint32_t gen = (uint32_t)(uintptr_t)b;
  if (s->state == PA_STREAM_TERMINATED || s->state == PA_STREAM_FAILED) {
    lg("stream state -> %d skipped (terminal %d)", (int)st, (int)s->state);
    return;
  }
  if (gen != 0 && gen != __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE)) {
    lg("stream state -> %d skipped (stale gen %u != %u)", (int)st, (unsigned)gen,
       (unsigned)__atomic_load_n(&s->gen, __ATOMIC_ACQUIRE));
    return;
  }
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
/* Bounded non-blocking TCP connect: never block the writing (guest) thread unboundedly. */
static int tcp_connect_bounded(const struct sockaddr_in* a, uint64_t timeout_ns) {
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
  const uint64_t deadline_ns = now_ns() + timeout_ns;
  for (;;) {
    if (now_ns() >= deadline_ns) {
      close(fd);
      return -1;
    }
    struct pollfd pfd = {fd, POLLOUT, 0};
    const uint64_t now = now_ns();
    if (now >= deadline_ns) {
      close(fd);
      return -1;
    }
    uint64_t rem_ns = deadline_ns - now;
    int timeout_ms = (int)((rem_ns + 999999ull) / 1000000ull);
    if (timeout_ms <= 0) timeout_ms = 1;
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

/* Send all bytes before one absolute deadline on a non-blocking socket; -1 on
 * failure/timeout (the caller then closes the fd: a partial frame must never be
 * left behind). The deadline is checked at the top of every retry iteration,
 * including after EINTR. */
static int tcp_send_all_bounded(int fd, const uint8_t* p, size_t n, uint64_t deadline_ns) {
  while (n > 0) {
    if (now_ns() >= deadline_ns) return -1;
    const ssize_t w = send(fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (w > 0) {
      p += (size_t)w;
      n -= (size_t)w;
      continue;
    }
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      const uint64_t now = now_ns();
      if (now >= deadline_ns) return -1;
      uint64_t rem_ns = deadline_ns - now;
      int timeout_ms = (int)((rem_ns + 999999ull) / 1000000ull);
      if (timeout_ms <= 0) timeout_ms = 1;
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

/* Minimum seconds between AUDIO_SIGNAL frames; SR_PULSE_SIGNAL_MS overrides the 500 ms default. */
static double signal_interval_s(void) {
  const char* e = getenv("SR_PULSE_SIGNAL_MS");
  if (e && *e) {
    const double ms = atof(e);
    if (ms >= 0.0 && ms < 600000.0) return ms / 1000.0;
  }
  return 0.5;
}

/* Exponential reconnect backoff: 1 s -> 2 s -> 4 s -> 5 s cap. */
static void out_schedule_retry(pa_stream* s) {
  const double delay = s->out_backoff > 0.0 ? s->out_backoff : 1.0;
  s->out_retry = now_s() + delay;
  s->out_backoff = delay < 1.0 ? 1.0 : delay < 2.0 ? 2.0 : delay < 4.0 ? 4.0 : 5.0;
}
static void out_send_failed(pa_stream* s) {
  if (s->out_fd >= 0) close(s->out_fd);
  s->out_fd = -1;
  lg("output disconnected");
  out_schedule_retry(s);
}
static void out_delivery_ok(pa_stream* s) {
  s->out_backoff = 0.0;
  s->out_retry = 0.0;
}

static void stream_output(pa_stream* s, const uint8_t* data, size_t frames) {
  pthread_mutex_lock(&s->out_mx);
  if (s->disconnected) {
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  if (s->out_fd < 0 && s->out_tcp && now_s() >= s->out_retry) {
    char host[sizeof s->out_path];
    snprintf(host, sizeof host, "%s", s->out_path);
    char* colon = strrchr(host, ':');
    int connected = 0;
    if (colon) {
      *colon = 0;
      const int port = atoi(colon + 1);
      struct sockaddr_in a;
      memset(&a, 0, sizeof a);
      a.sin_family = AF_INET;
      if (port > 0 && port <= 65535 && inet_pton(AF_INET, host, &a.sin_addr) == 1) {
        a.sin_port = htons((uint16_t)port);
        const int fd = tcp_connect_bounded(&a, CONNECT_TIMEOUT_NS);
        if (fd >= 0) {
          s->out_fd = fd;
          s->signal_last = now_s();
          lg("output connected: tcp %s", s->out_path);
          connected = 1;
        }
      }
    }
    if (!connected) out_schedule_retry(s);
  }
  if (s->out_fd < 0 && s->out_unix && now_s() >= s->out_retry) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path, s->out_path, sizeof a.sun_path - 1);
    if (fd >= 0 && connect(fd, (struct sockaddr*)&a, sizeof a) == 0) {
      s->out_fd = fd;
      lg("output connected: %s", s->out_path);
    } else {
      if (fd >= 0) close(fd);
      out_schedule_retry(s);
    }
  }
  if (s->out_fd < 0) {
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  /* Soloist flushed (a skip, a seek): the radio drops the old audio it still holds, right before
   * the new audio. Sent from here, the writing thread, so frames never interleave. Emitted on a
   * silent call too (frames == 0), so a flush with no audio behind it still reaches the radio. */
  if (s->out_tcp && __atomic_exchange_n(&s->flush_pending, 0, __ATOMIC_ACQ_REL)) {
    static const uint8_t fl[5] = {4, 0, 0, 0, 0};
    const uint64_t deadline_ns = now_ns() + FRAME_SEND_BUDGET_NS;
    /* bounded: on failure/timeout close at once, never leave a partial frame */
    if (tcp_send_all_bounded(s->out_fd, fl, 5, deadline_ns) != 0) {
      out_send_failed(s);
      pthread_mutex_unlock(&s->out_mx);
      return;
    }
    out_delivery_ok(s);
  }
  if (frames == 0) {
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
  int pre_peak = 0; /* max |pre-gain| sample scaled to int16 0..32767 */
  for (size_t i = 0; i < frames; ++i) {
    const uint8_t* fp = data + i * s->frame;
    const float s0 = sample_at(s, fp, 0);
    const float s1 = nch > 1 ? sample_at(s, fp, 1) : s0;
    float ap = fabsf(s0);
    const float a1 = fabsf(s1);
    if (a1 > ap) ap = a1;
    const float scaled = ap * 32767.0f + 0.5f;
    const int pk = scaled >= 32767.0f ? 32767 : (ap > 0.0f ? (int)scaled : 0);
    if (pk > pre_peak) pre_peak = pk;
    int16_t cur[2];
    cur[0] = to16(s0 * gain);
    cur[1] = to16(s1 * gain);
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
  const uint64_t deadline_ns = now_ns() + FRAME_SEND_BUDGET_NS;
  if (s->out_tcp && left) { /* frame header: type 1 (PCM), little-endian length */
    uint8_t hdr[5] = {1, (uint8_t)left, (uint8_t)(left >> 8), (uint8_t)(left >> 16), (uint8_t)(left >> 24)};
    if (tcp_send_all_bounded(s->out_fd, hdr, 5, deadline_ns) != 0) {
      out_send_failed(s);
      pthread_mutex_unlock(&s->out_mx);
      return;
    }
  }
  if (s->out_tcp) {
    if (left && tcp_send_all_bounded(s->out_fd, p, left, deadline_ns) != 0) {
      out_send_failed(s);
      pthread_mutex_unlock(&s->out_mx);
      return;
    }
    /* AUDIO_SIGNAL telemetry after the PCM frame: pre-gain peak and client volume
     * gain (permille), throttled to signal_interval_s() (default 500 ms, first
     * signal no sooner than one interval after connect). It shares the frame's
     * deadline; on a failed or partial send close at once like PCM/FLUSH so a
     * partial frame never corrupts the TCP framing stream. */
    const double now = now_s();
    if (s->signal_last == 0.0 || now - s->signal_last >= signal_interval_s()) {
      s->signal_last = now;
      int gain_permille = (int)(gain * 1000.0f + 0.5f);
      if (gain_permille < 0) gain_permille = 0;
      if (gain_permille > 1000) gain_permille = 1000;
      uint8_t sig[9];
      sig[0] = 6; /* AUDIO_SIGNAL */
      sig[1] = 4, sig[2] = 0, sig[3] = 0, sig[4] = 0; /* frame header: u32 LE length */
      sig[5] = (uint8_t)(pre_peak & 0xff);
      sig[6] = (uint8_t)((pre_peak >> 8) & 0xff);
      sig[7] = (uint8_t)(gain_permille & 0xff);
      sig[8] = (uint8_t)((gain_permille >> 8) & 0xff);
      if (tcp_send_all_bounded(s->out_fd, sig, sizeof sig, deadline_ns) != 0) {
        out_send_failed(s);
        pthread_mutex_unlock(&s->out_mx);
        return;
      }
    }
    out_delivery_ok(s);
    pthread_mutex_unlock(&s->out_mx);
    return;
  }
  while (left) {
    ssize_t w = s->out_unix ? send(s->out_fd, p, left, MSG_NOSIGNAL | MSG_DONTWAIT) : write(s->out_fd, p, left);
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      __atomic_add_fetch(&s->silent_drops, 1, __ATOMIC_RELAXED);
      break; /* reader slow: drop, never block */
    }
    if (w <= 0) {
      if (s->out_unix) {
        out_send_failed(s);
      }
      break;
    }
    p += w, left -= (size_t)w;
  }
  if (left == 0) out_delivery_ok(s);
  pthread_mutex_unlock(&s->out_mx);
}

/* ------------------------------------------------------------------ mainloop thread */
static void* loop_main(void* arg) {
  pa_threaded_mainloop* m = arg;
#ifdef SLX_BUILTIN
  /* Guest callbacks need a guest TCB on this host thread. Allocate it once
   * before the loop runs; if that fails, start reports failure and the loop
   * never runs without a TCB. */
  slx_tcb* tcb = slx_new_tcb();
  pthread_mutex_lock(&m->start_mx);
  if (!tcb) {
    m->start_failed = 1;
    m->started = 1;
    pthread_cond_broadcast(&m->start_cv);
    pthread_mutex_unlock(&m->start_mx);
    lg("callback thread: no guest TCB");
    return NULL;
  }
  m->started = 1;
  pthread_cond_broadcast(&m->start_cv);
  pthread_mutex_unlock(&m->start_mx);
  /* Per-thread signal altstack: one host-page guard below a stack rounded up
   * to the host page size (16 KiB pages on the PS5). */
  const long ps = sysconf(_SC_PAGESIZE);
  const size_t guard = (ps > 0) ? (size_t)ps : 16384u;
  const size_t sigstk = (size_t)SIGSTKSZ;
  const size_t min_stk = (sigstk > 65536u) ? sigstk : 65536u;
  const size_t stk_sz = (min_stk + guard - 1u) & ~(guard - 1u);
  uint8_t* alt = (uint8_t*)mmap(NULL, guard + stk_sz, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  uint8_t* alt_stack = NULL;
  if (alt != MAP_FAILED) {
    if (mprotect(alt, guard, PROT_NONE) == 0) {
      stack_t ss;
      memset(&ss, 0, sizeof ss);
      ss.ss_sp = alt + guard;
      ss.ss_size = stk_sz;
      ss.ss_flags = 0;
      if (sigaltstack(&ss, NULL) == 0) {
        alt_stack = (uint8_t*)ss.ss_sp;
      } else {
        munmap(alt, guard + stk_sz);
      }
    } else {
      munmap(alt, guard + stk_sz);
    }
  }
#else
  pthread_mutex_lock(&m->start_mx);
  m->started = 1;
  pthread_cond_broadcast(&m->start_cv);
  pthread_mutex_unlock(&m->start_mx);
#endif
  pthread_mutex_lock(&m->mx);
  while (m->running) {
    int budget = 64; /* re-check loop->stop after a bounded number of jobs */
    while (m->head && budget-- > 0 && m->running) {
      job* j = m->head;
      m->head = j->next;
      if (!m->head) m->tail = NULL;
      if (m->qlen) m->qlen--;
      if (j->fn) j->fn(j->a, j->b, j->c);
      if (j->release) j->release(j->a);
      free(j);
    }
    for (int i = 0; i < 8; ++i)
      if (m->streams[i]) stream_clock(m->streams[i]);
    __atomic_add_fetch(&m->wake_seq, 1, __ATOMIC_RELAXED);
    pthread_cond_broadcast(&m->cond); /* writable space may have grown */
    pthread_mutex_unlock(&m->mx);
    usleep(5000);
    pthread_mutex_lock(&m->mx);
  }
  pthread_mutex_unlock(&m->mx);
#ifdef SLX_BUILTIN
  slx_run_thread_dtors(); /* guest TLS destructors, while this thread's TCB is still live */
  if (alt_stack) {
    stack_t cur;
    memset(&cur, 0, sizeof cur);
    int unmap = 0;
    if (sigaltstack(NULL, &cur) == 0) {
      if (cur.ss_flags & SS_DISABLE) {
        unmap = 1; /* no altstack active */
      } else if (cur.ss_sp == (void*)alt_stack) {
        stack_t dis;
        memset(&dis, 0, sizeof dis);
        dis.ss_flags = SS_DISABLE;
        if (sigaltstack(&dis, NULL) == 0) unmap = 1;
      } else {
        unmap = 1; /* replaced: ours is no longer active */
      }
    }
    if (unmap) munmap(alt, guard + stk_sz);
  }
  if (tcb) slx_free_tcb(tcb);
#endif
  return NULL;
}

static void api_unimpl(void) { lg("UNIMPLEMENTED mainloop api call"); }

API pa_threaded_mainloop* pa_threaded_mainloop_new(void) {
  pa_threaded_mainloop* m = calloc(1, sizeof *m);
  if (!m) return NULL;
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutex_init(&m->mx, &a);
  pthread_mutexattr_destroy(&a);
  pthread_mutex_init(&m->start_mx, NULL);
  pthread_cond_init(&m->cond, NULL);
  pthread_cond_init(&m->accept, NULL);
  pthread_cond_init(&m->start_cv, NULL);
  m->api.userdata = m;
  /* Clients normally only pass the api to pa_context_new; trap anything else loudly. */
  void** fp = (void**)&m->api.io_new;
#ifdef SLX_BUILTIN
  void* trap = slx_stub_for("pa_mainloop_api_unimplemented", (void*)api_unimpl);
  if (!trap) { /* stub table exhausted: refuse the mainloop, never write NULL into the api */
    slx_log("fakepulse: stub table exhausted, pa_threaded_mainloop_new refused");
    pthread_cond_destroy(&m->start_cv);
    pthread_cond_destroy(&m->accept);
    pthread_cond_destroy(&m->cond);
    pthread_mutex_destroy(&m->start_mx);
    pthread_mutex_destroy(&m->mx);
    free(m);
    return NULL;
  }
#else
  void* trap = (void*)api_unimpl;
#endif
  for (void** e = fp; e < (void**)(&m->api + 1); ++e) *e = trap;
  lg("threaded_mainloop_new");
  return m;
}
API int pa_threaded_mainloop_start(pa_threaded_mainloop* m) {
  if (!m) return -1;
  pthread_mutex_lock(&m->mx);
  m->running = 1;
  m->stopped = 0;
  m->dead = 0;
  pthread_mutex_unlock(&m->mx);
  pthread_mutex_lock(&m->start_mx);
  m->started = 0;
  m->start_failed = 0;
  pthread_mutex_unlock(&m->start_mx);
  lg("threaded_mainloop_start");
  if (pthread_create(&m->th, NULL, loop_main, m) != 0) {
    pthread_mutex_lock(&m->mx);
    m->running = 0;
    pthread_mutex_unlock(&m->mx);
    return -1;
  }
  pthread_mutex_lock(&m->start_mx);
  while (!m->started) pthread_cond_wait(&m->start_cv, &m->start_mx);
  const int failed = m->start_failed;
  if (failed) {
    m->started = 0;
    m->start_failed = 0;
  }
  pthread_mutex_unlock(&m->start_mx);
  if (failed) {
    pthread_mutex_lock(&m->mx);
    m->running = 0;
    pthread_mutex_unlock(&m->mx);
    pthread_join(m->th, NULL);
    return -1;
  }
  return 0;
}
API void pa_threaded_mainloop_stop(pa_threaded_mainloop* m) {
  if (!m) return;
  pthread_mutex_lock(&m->mx);
  m->stopped = 1;
  m->running = 0;
  m->dead = 1;
  pthread_cond_broadcast(&m->cond); /* wake waiters so they see running==0/dead */
  pthread_mutex_unlock(&m->mx);
  pthread_mutex_lock(&m->start_mx);
  const int was_started = m->started;
  m->started = 0;
  pthread_mutex_unlock(&m->start_mx);
  if (!was_started) {
    pthread_mutex_lock(&m->mx);
    job* leftover = m->head;
    m->head = m->tail = NULL;
    m->qlen = 0;
    pthread_mutex_unlock(&m->mx);
    release_jobs(leftover);
    return;
  }
  pthread_join(m->th, NULL);
  pthread_mutex_lock(&m->mx);
  job* leftover = m->head;
  m->head = m->tail = NULL;
  m->qlen = 0;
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
  m->qlen = 0;
  pthread_mutex_unlock(&m->mx);
  release_jobs(leftover);
}
API void pa_threaded_mainloop_lock(pa_threaded_mainloop* m) { pthread_mutex_lock(&m->mx); }
API void pa_threaded_mainloop_unlock(pa_threaded_mainloop* m) { pthread_mutex_unlock(&m->mx); }
API void pa_threaded_mainloop_wait(pa_threaded_mainloop* m) {
  if (!m) return;
  const uint64_t seq = __atomic_load_n(&m->wake_seq, __ATOMIC_RELAXED);
  while (m->running && !m->dead) {
    pthread_cond_wait(&m->cond, &m->mx);
    if (__atomic_load_n(&m->wake_seq, __ATOMIC_RELAXED) != seq) break;
  }
}
API void pa_threaded_mainloop_signal(pa_threaded_mainloop* m, int wait_for_accept) {
  (void)wait_for_accept;
  if (!m) return;
  __atomic_add_fetch(&m->wake_seq, 1, __ATOMIC_RELAXED);
  pthread_cond_broadcast(&m->cond);
}
API pa_mainloop_api* pa_threaded_mainloop_get_api(pa_threaded_mainloop* m) { return &m->api; }

/* ------------------------------------------------------------------ context API */
API pa_context* pa_context_new(pa_mainloop_api* api, const char* name) {
  pa_context* c = calloc(1, sizeof *c);
  if (!c) return NULL;
  c->refs = 1;
  c->ml = api ? (pa_threaded_mainloop*)api->userdata : NULL;
  c->state = PA_CONTEXT_UNCONNECTED;
  pa_cvolume_set(&c->vol, 2, PA_VOLUME_NORM);
  lg("context_new(%s)", name ? name : "");
  return c;
}
API void pa_context_unref(pa_context* c) { if (c && __atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) free(c); }
API pa_context* pa_context_ref(pa_context* c) {
  if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
  return c;
}
API void pa_context_set_state_callback(pa_context* c, pa_context_notify_cb_t cb, void* ud) {
  c->state_cb = cb, c->state_ud = ud;
}
API int pa_context_connect(pa_context* c, const char* server, pa_context_flags_t flags, const pa_spawn_api* api) {
  (void)api;
  if (!c) return -1;
  if (c->state == PA_CONTEXT_TERMINATED || c->state == PA_CONTEXT_FAILED) {
    lg("context_connect refused: context already terminal (state %d)", (int)c->state);
    return -1;
  }
  lg("context_connect(server=%s, flags=%d)", server ? server : "default", (int)flags);
  /* Hold a reference across the whole connect: a synchronous CONNECTING callback
   * may disconnect and drop the caller's last reference. */
  pa_context_ref(c);
  const uint32_t gen = __atomic_add_fetch(&c->gen, 1, __ATOMIC_ACQ_REL);
  /* like libpulse: CONNECTING is entered synchronously, the rest from the loop.
   * Every transition carries this connection generation so a disconnect makes
   * already-queued transitions stale. */
  ctx_set_state(c, (void*)(uintptr_t)gen, PA_CONTEXT_CONNECTING);
  if (c->state == PA_CONTEXT_TERMINATED || c->state == PA_CONTEXT_FAILED ||
      __atomic_load_n(&c->gen, __ATOMIC_ACQUIRE) != gen) {
    lg("context_connect aborted after CONNECTING (state %d)", (int)c->state);
    pa_context_unref(c);
    return 0;
  }
  if (post_ctx(c, ctx_set_state, (void*)(uintptr_t)gen, PA_CONTEXT_AUTHORIZING) != 0 ||
      post_ctx(c, ctx_set_state, (void*)(uintptr_t)gen, PA_CONTEXT_SETTING_NAME) != 0 ||
      post_ctx(c, ctx_set_state, (void*)(uintptr_t)gen, PA_CONTEXT_READY) != 0) {
    __atomic_add_fetch(&c->gen, 1, __ATOMIC_ACQ_REL); /* invalidate any queued transition */
    pa_context_unref(c);
    return -1;
  }
  pa_context_unref(c);
  return 0;
}
API void pa_context_disconnect(pa_context* c) {
  if (!c) return;
  pa_threaded_mainloop* m = c->ml;
  if (m) pthread_mutex_lock(&m->mx);
  lg("context_disconnect (state was %d)", (int)c->state);
  __atomic_add_fetch(&c->gen, 1, __ATOMIC_ACQ_REL);
  const int torn_down = m && (m->dead || m->stopped);
  if (c->state != PA_CONTEXT_TERMINATED) {
    c->state = PA_CONTEXT_TERMINATED;
    lg("context state -> %d", (int)PA_CONTEXT_TERMINATED);
    pa_context_notify_cb_t cb = c->state_cb;
    void* ud = c->state_ud;
    if (cb && !torn_down) {
      __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
      CALL2(cb, c, ud);
      pa_context_unref(c); /* may free c; m memory stays valid (never freed) */
    }
  }
  if (m) pthread_mutex_unlock(&m->mx);
}
API pa_context_state_t pa_context_get_state(const pa_context* c) { return c->state; }
API int pa_context_errno(const pa_context* c) { (void)c; return PA_OK; }
API void pa_context_set_subscribe_callback(pa_context* c, pa_context_subscribe_cb_t cb, void* ud) {
  c->sub_cb = cb, c->sub_ud = ud;
}
API pa_operation* pa_context_subscribe(pa_context* c, pa_subscription_mask_t m, pa_context_success_cb_t cb, void* ud) {
  lg("context_subscribe(mask=%x)", (unsigned)m);
  pa_operation* op = op_new();
  if (!op) return NULL;
  if (post_ctx(c, op_success_ctx, (void*)cb, (intptr_t)ud) != 0) {
    pa_operation_unref(op);
    return NULL;
  }
  return op;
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
  pa_operation* op = op_new();
  if (!op) return NULL;
  sii_req* r = calloc(1, sizeof *r);
  if (!r) {
    pa_operation_unref(op);
    return NULL;
  }
  r->c = c, r->cb = cb, r->ud = ud, r->idx = idx;
  __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
  if (post_ref(c->ml, sink_input_reply, r, NULL, 0, sii_release) != 0) {
    pa_operation_unref(op);
    return NULL;
  }
  return op;
}
static void notify_volume_change(void* a, void* b, intptr_t idx) {
  (void)b;
  pa_context* c = a;
  if (c->sub_cb)
    CALL4(c->sub_cb, c, PA_SUBSCRIPTION_EVENT_SINK_INPUT | PA_SUBSCRIPTION_EVENT_CHANGE, (uint32_t)idx, c->sub_ud);
}
API pa_operation* pa_context_set_sink_input_volume(pa_context* c, uint32_t idx, const pa_cvolume* v,
                                                   pa_context_success_cb_t cb, void* ud) {
  pa_operation* op = op_new();
  if (!op) return NULL;
  if (v) c->vol = *v;
  lg("set_sink_input_volume(%u) -> %u/%u", idx, (unsigned)pa_cvolume_avg(&c->vol), (unsigned)PA_VOLUME_NORM);
  if (post_ctx(c, op_success_ctx, (void*)cb, (intptr_t)ud) != 0) {
    pa_operation_unref(op);
    return NULL;
  }
  post_ctx_notify(c, notify_volume_change, NULL, idx);
  return op;
}

/* ------------------------------------------------------------------ stream API */
API pa_stream* pa_stream_new_with_proplist(pa_context* c, const char* name, const pa_sample_spec* ss,
                                           const pa_channel_map* map, pa_proplist* p) {
  (void)map, (void)p;
  if (!c || !c->ml) return NULL;
  pa_stream* s = calloc(1, sizeof *s);
  if (!s) return NULL;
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
API pa_stream* pa_stream_ref(pa_stream* s) {
  if (s) __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
  return s;
}
API void pa_stream_unref(pa_stream* s) {
  if (!s) return;
  pa_threaded_mainloop* m = s->ctx ? s->ctx->ml : NULL;
  /* Serialize the final drop and list unlink against stream_clock, which runs
   * under m->mx: the loop must never see a stream at refs <= 0 and post a job
   * that resurrects it. */
  if (m) pthread_mutex_lock(&m->mx);
  if (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) != 0) {
    if (m) pthread_mutex_unlock(&m->mx);
    return;
  }
  if (m) {
    for (int i = 0; i < 8; ++i)
      if (m->streams[i] == s) m->streams[i] = NULL;
    pthread_mutex_unlock(&m->mx);
  }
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
  if (!s) return -1;
  /* Hold a reference across the synchronous CREATING transition and the READY
   * job posting: a callback may drop the caller's last reference. */
  pa_stream_ref(s);
  const uint32_t gen = __atomic_add_fetch(&s->gen, 1, __ATOMIC_ACQ_REL);
  const char* path = getenv("SR_PULSE_OUT");
  pthread_mutex_lock(&s->out_mx);
  if (s->out_fd >= 0) {
    close(s->out_fd);
    s->out_fd = -1;
  }
  s->disconnected = 0;
  s->out_tcp = 0;
  s->out_unix = 0;
  s->out_retry = 0.0;
  s->out_backoff = 0.0;
  __atomic_store_n(&s->flush_pending, 0, __ATOMIC_RELEASE); /* no stale flush to a new transport */
  s->signal_last = now_s(); /* first AUDIO_SIGNAL no sooner than one signal interval after connect */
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
  stream_set_state(s, (void*)(uintptr_t)gen, PA_STREAM_CREATING);
  if (s->state == PA_STREAM_FAILED || s->state == PA_STREAM_TERMINATED ||
      __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE) != gen) {
    lg("stream_connect aborted after CREATING (state %d)", (int)s->state);
    pa_stream_unref(s);
    return -1;
  }
  if (post_stream(s, stream_set_state, (void*)(uintptr_t)gen, PA_STREAM_READY) != 0) {
    __atomic_add_fetch(&s->gen, 1, __ATOMIC_ACQ_REL); /* invalidate any queued transition */
    pa_stream_unref(s);
    return -1;
  }
  pa_stream_unref(s);
  return 0;
}
API int pa_stream_disconnect(pa_stream* s) {
  if (!s) return -1;
  lg("stream_disconnect");
  pa_threaded_mainloop* m = s->ctx ? s->ctx->ml : NULL;
  if (m) pthread_mutex_lock(&m->mx);
  __atomic_add_fetch(&s->gen, 1, __ATOMIC_ACQ_REL); /* stale transitions become invalid */
  pthread_mutex_lock(&s->out_mx);
  s->disconnected = 1;
  __atomic_store_n(&s->flush_pending, 0, __ATOMIC_RELEASE); /* never flush a future stream */
  const uint64_t drops = __atomic_load_n(&s->silent_drops, __ATOMIC_RELAXED);
  if (s->out_fd >= 0) {
    close(s->out_fd);
    s->out_fd = -1;
  }
  pthread_mutex_unlock(&s->out_mx);
  if (drops) lg("reader slow: dropped %llu chunks", (unsigned long long)drops);
  const int torn_down = m && (m->dead || m->stopped);
  if (s->state != PA_STREAM_TERMINATED) {
    s->state = PA_STREAM_TERMINATED;
    lg("stream state -> %d", (int)PA_STREAM_TERMINATED);
    pa_stream_notify_cb_t cb = s->state_cb;
    void* ud = s->state_ud;
    if (cb && !torn_down) {
      __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
      CALL2(cb, s, ud);
      pa_stream_unref(s); /* may free s; m memory stays valid */
    }
  }
  if (m) pthread_mutex_unlock(&m->mx);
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
  if (!s || s->frame == 0) {
    if (free_cb) CALL1(free_cb, data);
    return -1;
  }
  const size_t frames = n / s->frame;
  stream_clock(s);
  stream_output(s, data, frames);
  s->written += frames;
  if (!s->started) {
    s->started = 1;
    s->play_pos = (double)s->played;
    s->clock_t0 = now_s();
  }
  if (s->started_cb && !s->started_sent) {
    pa_threaded_mainloop* m = s->ctx ? s->ctx->ml : 0;
    int torn = !m;
    if (m) {
      pthread_mutex_lock(&m->mx);
      torn = m->dead || m->stopped;
      pthread_mutex_unlock(&m->mx);
    }
    if (torn) {
      /* loop stopped/freed: no delivery possible, don't queue or log each write */
    } else if (post_stream(s, stream_notify, (void*)s->started_cb, (intptr_t)s->started_ud) == 0) {
      s->started_sent = 1;
    } else {
      lg("started callback not queued");
    }
  }
  if (free_cb) CALL1(free_cb, data);
  return 0;
}
API pa_operation* pa_stream_cork(pa_stream* s, int b, pa_stream_success_cb_t cb, void* ud) {
  pa_operation* op = op_new();
  if (!op) return NULL;
  stream_clock(s);
  s->corked = b;
  lg("cork(%d)", b);
  if (post_stream(s, op_success_stream, (void*)cb, (intptr_t)ud) != 0) {
    pa_operation_unref(op);
    return NULL;
  }
  return op;
}
API int pa_stream_is_corked(const pa_stream* s) { return s->corked; }
API pa_operation* pa_stream_flush(pa_stream* s, pa_stream_success_cb_t cb, void* ud) {
  pa_operation* op = op_new();
  if (!op) return NULL;
  stream_clock(s);
  s->written = s->played;
  s->play_pos = (double)s->played;
  __atomic_store_n(&s->flush_pending, 1, __ATOMIC_RELEASE);
  lg("flush");
  if (post_stream(s, op_success_stream, (void*)cb, (intptr_t)ud) != 0) {
    pa_operation_unref(op);
    return NULL;
  }
  return op;
}
API pa_operation* pa_stream_update_timing_info(pa_stream* s, pa_stream_success_cb_t cb, void* ud) {
  pa_operation* op = op_new();
  if (!op) return NULL;
  if (post_stream(s, op_success_stream, (void*)cb, (intptr_t)ud) != 0) {
    pa_operation_unref(op);
    return NULL;
  }
  return op;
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
    {"pa_context_ref", (void*)pa_context_ref},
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
    {"pa_stream_ref", (void*)pa_stream_ref},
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
