/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 ZackBeal */
/*
 * trace_test: proves slx's trace-file writes survive a crash (post_call lines
 * flushed through write(2), no stdio buffering to drop) and that concurrent
 * writes from multiple threads on the shared fd do not tear each other.
 *
 * Mirrors slx.c:
 *   - g_trace_fd is a raw file descriptor (open(path, O_CREAT|O_TRUNC|O_WRONLY)).
 *   - slx_post_call writes "%p %s -> 0x%llx errno %d\n" via write(fd, buf, n).
 *   - No stdio buffering, no FILE* lock, no shared pthread mutex.
 *   - (slx_pre_call does NOT write; the syscall load during Soloist's ~1M-call
 *     init stalls Spotify Connect mDNS. The CRASH report in slx.log names the
 *     faulting import, so trace.txt only needs the return trail.)
 *
 * Child runs a scripted pattern then _exit()s to simulate a signal default-raise.
 * The test does NOT link slx.c; it duplicates the write(2) shape.
 */
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE 1

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_fail;
#define CHECK(c) \
  do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

static int g_trace_fd = -1;

static int open_trace_like_slx(const char* path) {
  g_trace_fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
  return g_trace_fd >= 0;
}

static void trace_line(const char* s, int n) {
  if (g_trace_fd < 0) return;
  while (n > 0) {
    const ssize_t w = write(g_trace_fd, s, (size_t)n);
    if (w < 0) { if (errno == EINTR) continue; return; }
    if (w == 0) return;
    s += w; n -= (int)w;
  }
}

static int format_trace(char* buf, int cap, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, (size_t)(cap - 1), fmt, ap);
  va_end(ap);
  if (n < 0) return 0;
  if (n > cap - 2) n = cap - 2;
  buf[n++] = '\n';
  return n;
}

static void post_call_trace(void* tcb, const char* name, unsigned long long rax, int err) {
  char buf[160];
  const int n = format_trace(buf, sizeof buf, "%p %s -> 0x%llx errno %d",
                             tcb, name, rax, err);
  trace_line(buf, n);
}

enum scenario {
  SCENARIO_CRASH_AFTER_SOME_POSTS,
  SCENARIO_CLEAN_RETURN,
  SCENARIO_TWO_THREADS,
};

#define NTHREAD_LINES 100

static void* thread_writer(void* arg) {
  const uintptr_t tcb_int = (uintptr_t)arg;
  for (int i = 0; i < NTHREAD_LINES; ++i) {
    post_call_trace((void*)tcb_int, "pthread_mutex_lock", 0, 0);
  }
  return NULL;
}

static void child_run(const char* path, enum scenario s) {
  if (!open_trace_like_slx(path)) _exit(42);
  switch (s) {
    case SCENARIO_CRASH_AFTER_SOME_POSTS:
      /* Simulate v1.0.3 reporter shape: several imports returned normally,
       * then the thread crashes inside the next import. The preceding post
       * lines must survive _exit (which raw write(2) guarantees). */
      post_call_trace((void*)0x1234, "malloc", 0x5000, 0);
      post_call_trace((void*)0x1234, "free", 0, 0);
      post_call_trace((void*)0x1234, "pthread_mutex_lock", 0, 0);
      _exit(0);
    case SCENARIO_CLEAN_RETURN:
      post_call_trace((void*)0x1234, "open", 3, 0);
      _exit(0);
    case SCENARIO_TWO_THREADS: {
      pthread_t t;
      if (pthread_create(&t, NULL, thread_writer, (void*)(uintptr_t)0xAAAA) != 0) _exit(43);
      thread_writer((void*)(uintptr_t)0xBBBB);
      pthread_join(t, NULL);
      _exit(0);
    }
  }
  _exit(99);
}

static int make_path(char* path, size_t cap) {
  if (snprintf(path, cap, "/tmp/slx_trace_test_XXXXXX") >= (int)cap) return 0;
  int fd = mkstemp(path);
  if (fd < 0) return 0;
  close(fd);
  return 1;
}

static int run_child(const char* path, enum scenario s) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid < 0) return 0;
  if (pid == 0) { child_run(path, s); _exit(99); }
  int status;
  pid_t w;
  do { w = waitpid(pid, &status, 0); } while (w < 0 && errno == EINTR);
  return w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static char g_buf[65536];
static size_t read_all(const char* path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return (size_t)-1;
  size_t total = 0;
  while (total < sizeof g_buf - 1) {
    ssize_t n = read(fd, g_buf + total, sizeof g_buf - 1 - total);
    if (n <= 0) break;
    total += (size_t)n;
  }
  close(fd);
  g_buf[total] = 0;
  return total;
}

int main(void) {
  char path[64];

  /* 1. Crash after some post lines land: unbuffered write(2) must persist
   *    them to disk, so reporters see the trail up to (but not including)
   *    the fatal import. */
  CHECK(make_path(path, sizeof path));
  CHECK(run_child(path, SCENARIO_CRASH_AFTER_SOME_POSTS));
  size_t n = read_all(path);
  CHECK(n != (size_t)-1);
  CHECK(strstr(g_buf, "malloc -> 0x5000 errno 0") != NULL);
  CHECK(strstr(g_buf, "free -> 0x0 errno 0") != NULL);
  CHECK(strstr(g_buf, "pthread_mutex_lock -> 0x0 errno 0") != NULL);
  unlink(path);

  /* 2. Clean return. */
  CHECK(make_path(path, sizeof path));
  CHECK(run_child(path, SCENARIO_CLEAN_RETURN));
  n = read_all(path);
  CHECK(n != (size_t)-1);
  CHECK(strstr(g_buf, "open -> 0x3 errno 0") != NULL);
  unlink(path);

  /* 3. Two threads writing the shared fd concurrently. Proves write(2)
   *    atomicity for short lines lets us run without a mutex: expect
   *    exactly 2 * NTHREAD_LINES complete, untorn lines. */
  CHECK(make_path(path, sizeof path));
  CHECK(run_child(path, SCENARIO_TWO_THREADS));
  n = read_all(path);
  CHECK(n != (size_t)-1);
  size_t newlines = 0;
  for (size_t i = 0; i < n; ++i) if (g_buf[i] == '\n') ++newlines;
  CHECK(newlines == (size_t)(2 * NTHREAD_LINES));
  size_t good_lines = 0;
  const char* p = g_buf;
  while (p < g_buf + n) {
    const char* nl = memchr(p, '\n', (g_buf + n) - p);
    if (!nl) break;
    size_t len = (size_t)(nl - p);
    /* Minimal shape: starts with "0x" and contains the expected post marker. */
    if (len >= 20 && p[0] == '0' && p[1] == 'x' &&
        memmem(p, len, " pthread_mutex_lock -> ", 23) != NULL) {
      ++good_lines;
    }
    p = nl + 1;
  }
  CHECK(good_lines == (size_t)(2 * NTHREAD_LINES));
  unlink(path);

  printf("%s (%d failure(s))\n", g_fail ? "FAILED" : "ok", g_fail);
  return g_fail ? 1 : 0;
}
