// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* Host tests for shadow sync. Every sync operation goes through the
 * function slx_find_impl resolves (the production shims_core entries);
 * shadow_get/shadow_release/shadow_destroy are called directly only to
 * verify table hits/misses, the refcount EBUSY rule and release-by-identity,
 * which no shim exposes.
 *
 * Note on case (a): a host mutex's type cannot be queried with
 * pthread_mutexattr_gettype (that reads an attr, not a mutex), so the
 * types are verified behaviourally (recursive double-lock succeeds,
 * errorcheck returns EDEADLK) plus, on glibc hosts, the __kind word at
 * offset 16 of the shadow object itself. */
#define _GNU_SOURCE
#undef NDEBUG
#include "shadow_sync.h"
#include "shims.h"
#include "slx.h"
#include "trace_session.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------ slx stubs */
static slx_tcb t_tcb;
int slx_shadow_sync_enabled;
int slx_verbose;
int64_t slx_slow_ns;
_Atomic uint64_t slx_hb_tick;
/* Deterministic RETIRING-state hook: block inside the unknown-layout log
 * (called with the table lock released while the creating slot is RETIRING). */
static _Atomic int g_block_unknown_mutex_log;
static _Atomic int g_unknown_mutex_log_entered;
static _Atomic int g_release_unknown_mutex_log;
slx_image g_img;
long slx_getdents64(int fd, void* buf, size_t n) { (void)fd, (void)buf, (void)n; return -1; }

/* Syscall-path shims supplied to shims_core.c for the host test. The real
 * shims_sys.c is not linked here, so these stand in for close/openat/fcntl
 * and can mock a >4 GiB lseek result. */
static _Atomic int g_lseek_mock;
static _Atomic long long g_lseek_mock_value;
static const char* g_openat_seen_path;

static off_t test_lseek(int fd, off_t off, int whence) {
  if (atomic_load(&g_lseek_mock)) return (off_t)atomic_load(&g_lseek_mock_value);
  return lseek(fd, off, whence);
}
static int test_close(int fd) {
  if (fd < 0) { errno = EBADF; return -1; }
  return close(fd);
}
static int test_openat(int dfd, const char* path, int flags, ...) {
  (void)dfd, (void)flags;
  va_list ap;
  va_start(ap, flags);
  (void)va_arg(ap, int);
  va_end(ap);
  g_openat_seen_path = path;
  errno = ENOENT;
  return -1;
}
static int test_fcntl(int fd, int cmd, ...) {
  (void)cmd;
  va_list ap;
  va_start(ap, cmd);
  (void)va_arg(ap, long);
  va_end(ap);
  (void)fd;
  errno = EBADF;
  return -1;
}
const slx_shim slx_shims_sys[] = {
    {"close", (void*)test_close},
    {"lseek", (void*)test_lseek},
    {"fcntl", (void*)test_fcntl},
    {"openat", (void*)test_openat},
    {"", 0},
};
const size_t slx_shims_sys_count = 4;
const slx_shim slx_shims_dl[] = {{"", 0}};
const size_t slx_shims_dl_count = 0;
const slx_shim slx_raw_imports[] = {{"", 0}};
const size_t slx_raw_imports_count = 0;

/* Crash-reporting stub for shims.c/shims_core.c abort/assert paths. */
static _Atomic int g_trace_crash_calls;
static _Atomic int g_trace_crash_sig;
static int g_trace_crash_fd = -1;
int trace_session_crash(int sig, uintptr_t address, uintptr_t context) {
  (void)address, (void)context;
  atomic_fetch_add(&g_trace_crash_calls, 1);
  atomic_store(&g_trace_crash_sig, sig);
  if (g_trace_crash_fd >= 0) {
    const int s = sig;
    const ssize_t n = write(g_trace_crash_fd, &s, sizeof s);
    (void)n;
  }
  return 0;
}

void slx_log(const char* fmt, ...) {
  if (atomic_load(&g_block_unknown_mutex_log) &&
      strncmp(fmt, "shadow: unknown static mutex layout", 35) == 0) {
    atomic_store(&g_unknown_mutex_log_entered, 1);
    while (!atomic_load(&g_release_unknown_mutex_log)) {
      struct timespec ts = {0, 1000000L};
      nanosleep(&ts, 0);
    }
  }
  if (!getenv("SHADOW_TEST_LOG")) return;
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "[shadow-test] ");
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
}
slx_tcb* slx_cur(void) { return &t_tcb; }
slx_tcb* slx_new_tcb(void) { return &t_tcb; }
void slx_free_tcb(slx_tcb* t) { (void)t; }
slx_tcb* slx_tcb_from_fsbase(uint64_t f) { (void)f; return 0; }
uint64_t slx_call_guest(void* fn, void* t, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
  (void)t, (void)b, (void)c, (void)d;
  if (fn) ((void (*)(void*))fn)((void*)(uintptr_t)a);
  return 0;
}
uint64_t slx_call_guest5(void* fn, void* t, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) {
  (void)fn, (void)t, (void)a, (void)b, (void)c, (void)d, (void)e;
  return 0;
}
void slx_pre_call(void) {}
slx_tcb* slx_post_call(uint64_t v) { (void)v; return &t_tcb; }
const char* slx_self_dir(void) { return "."; }
void slx_on_clean_exit(void) {}
uint64_t slx_host_fsbase(void) { return 0; }
uint64_t slx_raw_get_fs(void) { return 0; }
uintptr_t slx_guest_base(void) { return 0; }
size_t slx_guest_size(void) { return 0; }
int slx_trace_to(const char* p) { (void)p; return 0; }
void* slx_guest_sym(const char* n) { (void)n; return 0; }
void trace_session_arg(uint16_t idx, uintptr_t a0, uint64_t ra) { (void)idx, (void)a0, (void)ra; }

/* ------------------------------------------------------------ shim fns */
typedef int (*fn1_t)(void*);
typedef int (*fn2_t)(void*, const void*);
typedef int (*cond_wait_t)(void*, void*, const struct timespec*);
typedef int (*attr1_t)(uint32_t*);
typedef int (*attr_set_t)(uint32_t*, int);
typedef int (*attr_get_t)(const uint32_t*, int*);

static fn1_t p_lock, p_unlock, p_trylock, p_mutex_destroy;
static fn2_t p_mutex_init, p_cond_init, p_rwlock_init;
static int (*p_timedlock)(void*, const struct timespec*);
static fn1_t p_cond_signal, p_cond_broadcast, p_cond_destroy;
static fn1_t p_rdlock, p_wrlock, p_tryrd, p_trywr, p_rwunlock, p_rw_destroy;
static int (*p_wait)(void*, void*);
static cond_wait_t p_timedwait;
static int (*p_clockwait)(void*, void*, int, const struct timespec*);
static attr1_t p_mattr_init, p_cattr_init;
static attr_set_t p_mattr_settype, p_cattr_setclock;
static attr_get_t p_cattr_getclock;

static void* resolve(const char* name) {
  void* f = slx_find_impl(name);
  assert(f);
  return f;
}

static void sleep_ms(long ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (ms % 1000) * 1000000L;
  nanosleep(&ts, 0);
}

/* Guest sync objects are only ever borrowed as keys in shadow mode, but
 * allocate generously: the disabled-passthrough case writes a host object
 * into the buffer in place. */
static uint8_t* guest_obj(void) {
  uint8_t* p = calloc(1, 128);
  assert(p);
  return p;
}
static void set_guest_kind(uint8_t* obj, uint32_t kind) { memcpy(obj + 16, &kind, sizeof kind); }

static int linux_of(int host_err) { return slx_errno_to_linux(host_err); }

/* ------------------------------------------------------------ (a) types */
static void check_shadow_kind(uint8_t* guest, int expect_linux_kind) {
  void* h = shadow_get(SHADOW_MUTEX, (uintptr_t)guest);
  assert(h);
#if defined(__GLIBC__)
  uint32_t k = 0;
  memcpy(&k, (const uint8_t*)h + 16, sizeof k); /* glibc host __kind */
  /* Mask off glibc's upper internal flags (e.g. PTHREAD_MUTEX_NO_ELISION_NP
   * = 0x200 on lock-elision builds such as Ubuntu 24.04) matching glibc's
   * PTHREAD_MUTEX_TYPE_MASK (0x7f). */
  assert((int)(k & 0x7fu) == expect_linux_kind);
#else
  (void)expect_linux_kind; /* behavioural checks in the caller cover this */
#endif
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)guest, h) == 0);
}

static void test_disabled_passthrough(void) {
  uint8_t* gm = guest_obj();
  assert(p_mutex_init(gm, 0) == 0);
  assert(p_lock(gm) == 0);
  assert(p_unlock(gm) == 0);
  assert(p_mutex_destroy(gm) == 0);
  free(gm);
}

static void test_static_types(void) {
  uint8_t* normal = guest_obj(); /* all zero: PTHREAD_MUTEX_INITIALIZER */
  uint8_t* recurs = guest_obj();
  set_guest_kind(recurs, 1);
  uint8_t* errchk = guest_obj();
  set_guest_kind(errchk, 2);

  assert(p_lock(normal) == 0);
  assert(p_trylock(normal) == linux_of(EBUSY)); /* held by this thread */
  assert(p_unlock(normal) == 0);

  assert(p_lock(recurs) == 0);
  assert(p_lock(recurs) == 0); /* only a recursive mutex allows this */
  assert(p_unlock(recurs) == 0);
  assert(p_unlock(recurs) == 0);

  assert(p_lock(errchk) == 0);
  assert(p_lock(errchk) == linux_of(EDEADLK));
  assert(p_unlock(errchk) == 0);

  check_shadow_kind(normal, 0);
  check_shadow_kind(recurs, 1);
  check_shadow_kind(errchk, 2);

  /* Explicit attr: guest type 2 (errorcheck) converted by mutex_init. */
  uint32_t ga = 0;
  assert(p_mattr_init(&ga) == 0);
  assert(p_mattr_settype(&ga, 2) == 0);
  uint8_t* expl = guest_obj();
  assert(p_mutex_init(expl, &ga) == 0);
  assert(p_lock(expl) == 0);
  assert(p_lock(expl) == linux_of(EDEADLK));
  assert(p_unlock(expl) == 0);

  /* The mapping constants themselves, via the host attr API. */
  pthread_mutexattr_t ha;
  int got = -1;
  assert(!pthread_mutexattr_init(&ha));
  assert(!pthread_mutexattr_settype(&ha, PTHREAD_MUTEX_ERRORCHECK));
  assert(!pthread_mutexattr_gettype(&ha, &got));
  assert(got == PTHREAD_MUTEX_ERRORCHECK);
  pthread_mutexattr_destroy(&ha);

  assert(p_mutex_destroy(normal) == 0);
  assert(p_mutex_destroy(recurs) == 0);
  assert(p_mutex_destroy(errchk) == 0);
  assert(p_mutex_destroy(expl) == 0);
  free(normal), free(recurs), free(errchk), free(expl);
}

/* ------------------------------------------------- (b) cond timedwait */
static uint8_t *b_m, *b_c;
static _Atomic int b_waiting, b_done;
static int b_lock_rc, b_wait_rc, b_unlock_rc;

static void* b_thread(void* arg) {
  (void)arg;
  b_lock_rc = p_lock(b_m);
  atomic_store(&b_waiting, 1);
  struct timespec abst;
  clock_gettime(CLOCK_MONOTONIC, &abst);
  abst.tv_sec += 5;
  b_wait_rc = p_timedwait(b_c, b_m, &abst);
  b_unlock_rc = p_unlock(b_m);
  atomic_store(&b_done, 1);
  return 0;
}

static void test_cond_timedwait(void) {
  b_m = guest_obj();
  b_c = guest_obj();
  uint32_t ma = 0;
  assert(p_mattr_init(&ma) == 0);
  assert(p_mattr_settype(&ma, 2) == 0);
  assert(p_mutex_init(b_m, &ma) == 0);
  uint32_t ca = 0;
  assert(p_cattr_init(&ca) == 0);
  assert(p_cattr_setclock(&ca, 1) == 0); /* guest CLOCK_MONOTONIC */
  int got_clock = -1;
  assert(p_cattr_getclock(&ca, &got_clock) == 0);
  assert(got_clock == 1);
  assert(p_cond_init(b_c, &ca) == 0);

  pthread_t th;
  assert(!pthread_create(&th, 0, b_thread, 0));
  for (int i = 0; i < 5000 && !atomic_load(&b_waiting); ++i) sleep_ms(1);
  assert(atomic_load(&b_waiting));
  assert(p_lock(b_m) == 0); /* acquired only once the waiter releases it */
  assert(p_cond_signal(b_c) == 0);
  assert(p_unlock(b_m) == 0);
  assert(!pthread_join(th, 0));
  assert(b_lock_rc == 0);
  assert(b_wait_rc == 0);
  assert(b_unlock_rc == 0);
  assert(atomic_load(&b_done));
  assert(p_cond_destroy(b_c) == 0);
  assert(p_mutex_destroy(b_m) == 0);
  free(b_m), free(b_c);
}

/* ---------------------------------------------- (c) broadcast wakeups */
static uint8_t *c_m, *c_c;
static _Atomic int c_waiting, c_woke, c_go, c_err;

static void* c_waiter(void* arg) {
  (void)arg;
  if (p_lock(c_m)) { atomic_store(&c_err, 1); return 0; }
  atomic_fetch_add(&c_waiting, 1);
  while (!atomic_load(&c_go)) {
    if (p_wait(c_c, c_m)) { atomic_store(&c_err, 1); break; }
  }
  atomic_fetch_add(&c_woke, 1);
  if (p_unlock(c_m)) atomic_store(&c_err, 1);
  return 0;
}

static void test_broadcast(void) {
  c_m = guest_obj();
  c_c = guest_obj();
  enum { N = 5 };
  pthread_t th[N];
  for (int i = 0; i < N; ++i) assert(!pthread_create(&th[i], 0, c_waiter, 0));
  for (int i = 0; i < 5000 && atomic_load(&c_waiting) < N; ++i) sleep_ms(1);
  assert(atomic_load(&c_waiting) == N);
  assert(p_lock(c_m) == 0);
  atomic_store(&c_go, 1);
  assert(p_cond_broadcast(c_c) == 0);
  assert(p_unlock(c_m) == 0);
  for (int i = 0; i < N; ++i) assert(!pthread_join(th[i], 0));
  assert(!atomic_load(&c_err));
  assert(atomic_load(&c_woke) == N);
  assert(p_cond_destroy(c_c) == 0);
  assert(p_mutex_destroy(c_m) == 0);
  free(c_m), free(c_c);
}

/* ------------------------------------------------------- (d) rwlock */
static uint8_t* d_rw;
static _Atomic int d_got, d_cur, d_max;

static void* d_reader_block(void* arg) {
  (void)arg;
  if (p_rdlock(d_rw) == 0) {
    atomic_store(&d_got, 1);
    p_rwunlock(d_rw);
  }
  return 0;
}
static void* d_reader(void* arg) {
  (void)arg;
  if (p_rdlock(d_rw)) return 0;
  const int now = atomic_fetch_add(&d_cur, 1) + 1;
  int m = atomic_load(&d_max);
  while (now > m && !atomic_compare_exchange_weak(&d_max, &m, now)) {}
  sleep_ms(100);
  atomic_fetch_sub(&d_cur, 1);
  p_rwunlock(d_rw);
  return 0;
}

static void test_rwlock(void) {
  d_rw = guest_obj();
  assert(p_rwlock_init(d_rw, 0) == 0);
  assert(p_wrlock(d_rw) == 0);
  pthread_t th;
  assert(!pthread_create(&th, 0, d_reader_block, 0));
  sleep_ms(80);
  assert(!atomic_load(&d_got)); /* writer excludes the reader */
  assert(p_rwunlock(d_rw) == 0);
  assert(!pthread_join(th, 0));
  assert(atomic_load(&d_got));

  pthread_t rth[3];
  for (int i = 0; i < 3; ++i) assert(!pthread_create(&rth[i], 0, d_reader, 0));
  for (int i = 0; i < 3; ++i) assert(!pthread_join(rth[i], 0));
  assert(atomic_load(&d_max) == 3);

  assert(p_rdlock(d_rw) == 0);
  assert(p_trywr(d_rw) == linux_of(EBUSY));
  assert(p_rwunlock(d_rw) == 0);
  assert(p_tryrd(d_rw) == 0);
  assert(p_rwunlock(d_rw) == 0);
  assert(p_rw_destroy(d_rw) == 0);
  free(d_rw);
}

/* ------------------------------------- (e) capacity/tombstone/reuse */
static void test_capacity(void) {
  enum { N1 = 1024, NDEL = 500, NNEW = 500 };
  uint8_t** keys = calloc(N1 + NNEW, sizeof *keys);
  assert(keys);
  for (int i = 0; i < N1 + NNEW; ++i) keys[i] = guest_obj();
  for (int i = 0; i < N1; ++i) {
    assert(p_lock(keys[i]) == 0);
    assert(p_unlock(keys[i]) == 0);
  }
  /* EBUSY: held lock (host destroy refuses, slot survives) ... */
  assert(p_lock(keys[0]) == 0);
  assert(p_mutex_destroy(keys[0]) == linux_of(EBUSY));
  assert(p_unlock(keys[0]) == 0);
  /* ... and an outstanding table reference (direct API check). */
  void* held = shadow_get(SHADOW_MUTEX, (uintptr_t)keys[0]);
  assert(held);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)keys[0]) == EBUSY);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)keys[0], held) == 0);

  for (int i = 0; i < NDEL; ++i) assert(p_mutex_destroy(keys[i]) == 0);
  assert(shadow_get(SHADOW_MUTEX, (uintptr_t)keys[1]) == 0); /* tombstoned */
  void* hit = shadow_get(SHADOW_MUTEX, (uintptr_t)keys[600]);
  assert(hit);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)keys[600], hit) == 0);

  for (int i = 0; i < NNEW; ++i) {
    assert(p_lock(keys[N1 + i]) == 0);
    assert(p_unlock(keys[N1 + i]) == 0);
  }
  void* nhit = shadow_get(SHADOW_MUTEX, (uintptr_t)keys[N1 + 250]);
  assert(nhit);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)keys[N1 + 250], nhit) == 0);
  assert(shadow_get(SHADOW_MUTEX, (uintptr_t)keys[499]) == 0);

  for (int i = NDEL; i < N1 + NNEW; ++i) assert(p_mutex_destroy(keys[i]) == 0);
  for (int i = 0; i < N1 + NNEW; ++i) free(keys[i]);
  free(keys);
}

/* ------------------------------------------- (f) concurrent destroy */
static uint8_t* f_m;
static _Atomic int f_done, f_err;

static void* f_worker(void* arg) {
  (void)arg;
  for (int i = 0; i < 2000; ++i) {
    if (p_lock(f_m) || p_unlock(f_m)) { atomic_store(&f_err, 1); return 0; }
    atomic_fetch_add(&f_done, 1);
  }
  return 0;
}

static void test_concurrent_destroy(void) {
  f_m = guest_obj();
  enum { NT = 8 };
  pthread_t th[NT];
  for (int i = 0; i < NT; ++i) assert(!pthread_create(&th[i], 0, f_worker, 0));
  sleep_ms(10);
  int saw_busy = 0, saw_ok = 0;
  for (int i = 0; i < 50; ++i) {
    const int r = p_mutex_destroy(f_m);
    if (r == linux_of(EBUSY)) saw_busy = 1;
    else if (r == 0) saw_ok = 1;
    else { atomic_store(&f_err, 1); break; }
    sleep_ms(1);
  }
  (void)saw_busy, (void)saw_ok; /* either outcome is safe here */
  for (int i = 0; i < NT; ++i) assert(!pthread_join(th[i], 0));
  assert(!atomic_load(&f_err));
  assert(atomic_load(&f_done) == NT * 2000);
  assert(p_mutex_destroy(f_m) == 0);
  free(f_m);
}

/* -------------------------- (g) destroy/insert reuse race */
static uint8_t* u_m;
static void* u_first_host;
static _Atomic int u_held, u_go, u_start, u_destroyed, u_inserted_new, u_err;
static void* u_ins_host; /* written by u_inserter, read after join */

static void* u_holder(void* arg) {
  (void)arg;
  void* h = shadow_get(SHADOW_MUTEX, (uintptr_t)u_m);
  if (!h || h != u_first_host) atomic_store(&u_err, 1);
  atomic_store(&u_held, 1);
  while (!atomic_load(&u_go)) sleep_ms(1);
  if (h && shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, h) != 0) atomic_store(&u_err, 1);
  return 0;
}

static void* u_destroyer(void* arg) {
  (void)arg;
  while (!atomic_load(&u_start)) sleep_ms(1);
  for (int i = 0; i < 200000; ++i) {
    const int r = shadow_destroy(SHADOW_MUTEX, (uintptr_t)u_m);
    if (r == 0) { atomic_store(&u_destroyed, 1); return 0; }
    if (r != EBUSY) { atomic_store(&u_err, 1); return 0; }
    sleep_ms(0);
  }
  atomic_store(&u_err, 1);
  return 0;
}

static void* u_inserter(void* arg) {
  (void)arg;
  while (!atomic_load(&u_start)) sleep_ms(1);
  /* Generation is tracked by ordering, not pointer inequality: once the
   * destroyer has succeeded (u_destroyed), the next insert necessarily
   * creates generation 2 at the reused guest address. Its numeric address
   * may equal generation 1's if the allocator recycles the freed block
   * (ABA), so the test must not assert pointer inequality across a free. */
  for (int i = 0; i < 200000; ++i) {
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)u_m, (const void*)u_m);
    if (!h) continue; /* creation/destruction in flight: retry */
    if (atomic_load(&u_destroyed)) { /* first insert after the destroy: new generation */
      u_ins_host = h;
      atomic_store(&u_inserted_new, 1);
      if (shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, h) != 0) atomic_store(&u_err, 1);
      return 0;
    }
    if (shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, h) != 0) { atomic_store(&u_err, 1); return 0; }
  }
  atomic_store(&u_err, 1);
  return 0;
}

static void test_destroy_insert_reuse(void) {
  u_m = guest_obj();
  void* first = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)u_m, (const void*)u_m);
  assert(first);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, first) == 0);
  u_first_host = first;

  /* A second, simultaneously-live host object at a different guest key:
   * live allocations cannot share an address, so its distinctness from
   * `first` is guaranteed by the allocator contract (unlike a pointer
   * compared across a free/realloc, where ABA recycling is possible). */
  uint8_t* other_m = guest_obj();
  void* other = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)other_m, (const void*)other_m);
  assert(other);
  assert(other != first);

  /* EBUSY while another thread holds a reference; a release carrying a
   * bogus or foreign host pointer must fail ESTALE without dropping it. */
  pthread_t holder;
  assert(!pthread_create(&holder, 0, u_holder, 0));
  for (int i = 0; i < 5000 && !atomic_load(&u_held); ++i) sleep_ms(1);
  assert(atomic_load(&u_held));
  assert(!atomic_load(&u_err));
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)u_m) == EBUSY);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)u_m,
                         (const void*)((uintptr_t)first + 1)) == ESTALE);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, other) == ESTALE);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)u_m) == EBUSY);
  atomic_store(&u_go, 1);
  assert(!pthread_join(holder, 0));
  assert(!atomic_load(&u_err));
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)other_m, other) == 0);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)other_m) == 0);
  free(other_m);

  /* Race destroy of generation 1 against insert of generation 2 at the
   * same guest address, from two threads. */
  pthread_t ins, des;
  u_ins_host = 0;
  assert(!pthread_create(&ins, 0, u_inserter, 0));
  assert(!pthread_create(&des, 0, u_destroyer, 0));
  atomic_store(&u_start, 1);
  assert(!pthread_join(ins, 0));
  assert(!pthread_join(des, 0));
  assert(!atomic_load(&u_err));
  assert(atomic_load(&u_destroyed));
  assert(atomic_load(&u_inserted_new));
  assert(u_ins_host);
  /* No `u_ins_host != first` assertion: generation 2 was recorded by the
   * inserter only after the destroy succeeded (ordering), and its address
   * may legitimately equal `first`'s recycled block. Distinctness is
   * asserted below only against a simultaneously-live foreign object. */

  /* The slot now serves generation 2 (same live object); a release with a
   * foreign live pointer must fail ESTALE without dropping its ref. */
  void* second = shadow_get(SHADOW_MUTEX, (uintptr_t)u_m);
  assert(second == u_ins_host);
  uint8_t* other2_m = guest_obj();
  void* other2 = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)other2_m, (const void*)other2_m);
  assert(other2);
  assert(other2 != second); /* both live: distinct by allocator contract */
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, other2) == ESTALE);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)u_m) == EBUSY);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)u_m, second) == 0);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)u_m) == 0);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)other2_m, other2) == 0);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)other2_m) == 0);
  free(other2_m);
  free(u_m);
}

/* ------------------------------------- (h) fill stats / probe length */
static uint64_t test_hash_key(uintptr_t key) {
  uint64_t x = (uint64_t)key;
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}

static void test_fill_stats(void) {
  shadow_fill before[3], snap[3];
  shadow_fill_snapshot(before);
  const shadow_fill base = before[2]; /* rwlock */
  enum { N = 64 };
  uint8_t* keys[N];
  for (int i = 0; i < N; ++i) {
    keys[i] = guest_obj();
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, (uintptr_t)keys[i], 0);
    assert(h);
    assert(shadow_release(SHADOW_RWLOCK, (uintptr_t)keys[i], h) == 0);
  }
  shadow_fill_snapshot(snap);
  const uint32_t reused_tomb = base.tombstone - snap[2].tombstone;
  assert(reused_tomb <= base.tombstone);
  assert(snap[2].live == base.live + N);
  assert(snap[2].creates == base.creates + N);
  assert(snap[2].destroys == base.destroys);
  assert(snap[2].empty == base.empty - (N - reused_tomb));
  assert(snap[2].tombstone == base.tombstone - reused_tomb);
  assert(snap[2].retiring == 0);
  assert(snap[2].max_probe_len >= 1);

  void* held = shadow_get(SHADOW_RWLOCK, (uintptr_t)keys[0]);
  assert(held);
  assert(shadow_destroy(SHADOW_RWLOCK, (uintptr_t)keys[0]) == EBUSY);
  shadow_fill_snapshot(snap);
  assert(snap[2].busy_destroys == base.busy_destroys + 1);
  assert(shadow_release(SHADOW_RWLOCK, (uintptr_t)keys[0], held) == 0);

  /* Find two distinct opaque keys that hash to the same home slot. */
  shadow_fill_snapshot(snap);
  const uint32_t slots = snap[2].slots;
  const uint32_t mask = slots - 1;
  uintptr_t* seen = calloc(slots, sizeof *seen);
  assert(seen);
  uintptr_t c1 = 0, c2 = 0;
  for (uintptr_t k = 0x1000000; k < 0x1100000 && !c2; ++k) {
    const unsigned idx = (unsigned)(test_hash_key(k) & mask);
    if (!seen[idx]) seen[idx] = k;
    else { c1 = seen[idx]; c2 = k; }
  }
  free(seen);
  assert(c1 && c2);
  void* h1 = shadow_get_or_insert(SHADOW_RWLOCK, c1, 0);
  assert(h1);
  assert(shadow_release(SHADOW_RWLOCK, c1, h1) == 0);
  void* h2 = shadow_get_or_insert(SHADOW_RWLOCK, c2, 0);
  assert(h2);
  assert(shadow_release(SHADOW_RWLOCK, c2, h2) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[2].max_probe_len >= 2);
  void* h2b = shadow_get(SHADOW_RWLOCK, c2);
  assert(h2b == h2);
  assert(shadow_release(SHADOW_RWLOCK, c2, h2b) == 0);

  for (int i = 0; i < N; ++i) {
    assert(shadow_destroy(SHADOW_RWLOCK, (uintptr_t)keys[i]) == 0);
    free(keys[i]);
  }
  assert(shadow_destroy(SHADOW_RWLOCK, c1) == 0);
  assert(shadow_destroy(SHADOW_RWLOCK, c2) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[2].live == 0);
  assert(snap[2].retiring == 0);
}

/* ------------------------------------------ (i) cond host clock query */
static uint32_t guest_cond_tag1(const uint8_t* c) {
  uint32_t v = 0;
  memcpy(&v, c + 44, sizeof v);
  return v;
}

static void test_cond_clock_query(void) {
  uint8_t* c = guest_obj();
  uint32_t ca = 0;
  assert(p_cattr_init(&ca) == 0);
  assert(p_cattr_setclock(&ca, 1) == 0); /* guest CLOCK_MONOTONIC */
  assert(p_cond_init(c, &ca) == 0);
  int hc = -1;
  assert(shadow_cond_get_clock(c, &hc) == 0);
  assert(hc == slx_clock_to_host(1));
  assert(guest_cond_tag1(c) == 1u);

  /* Re-init the same guest address requesting CLOCK_REALTIME: the existing
   * LIVE shadow cond keeps its actual host clock and the guest tag must stay
   * consistent with that clock instead of being overwritten to realtime. */
  uint32_t ra = 0;
  assert(p_cattr_init(&ra) == 0);
  assert(p_cond_init(c, &ra) == 0);
  hc = -1;
  assert(shadow_cond_get_clock(c, &hc) == 0);
  assert(hc == slx_clock_to_host(1));
  assert(guest_cond_tag1(c) == 1u);

  uint8_t* absent = guest_obj();
  int other = -1;
  assert(shadow_cond_get_clock(absent, &other) == ENOENT);
  assert(shadow_cond_get_clock(0, &other) == EINVAL);
  assert(shadow_cond_get_clock(c, 0) == EINVAL);

  assert(p_cond_destroy(c) == 0);
  free(c), free(absent);
}

/* --------------------------------------- (j) cond clockwait validation */
static void test_cond_clockwait_validation(void) {
  uint8_t* m = guest_obj();
  uint8_t* c = guest_obj();
  assert(p_mutex_init(m, 0) == 0);
  uint32_t ca = 0;
  assert(p_cattr_init(&ca) == 0);
  assert(p_cattr_setclock(&ca, 1) == 0);
  assert(p_cond_init(c, &ca) == 0);

  struct timespec ts = {0, 0};
  assert(p_clockwait(c, m, 99, &ts) == EINVAL);
  assert(p_clockwait(c, m, -1, &ts) == EINVAL);
  assert(p_clockwait(c, m, 1, 0) == EINVAL);
  struct timespec bad = {0, -1};
  assert(p_clockwait(c, m, 1, &bad) == EINVAL);
  bad.tv_nsec = 1000000000L;
  assert(p_clockwait(c, m, 1, &bad) == EINVAL);
  /* Invalid own clock tag in the guest cond. */
  uint32_t saved = 0;
  memcpy(&saved, c + 44, sizeof saved);
  const uint32_t bad_own = 77;
  memcpy(c + 44, &bad_own, sizeof bad_own);
  assert(p_clockwait(c, m, 1, &ts) == EINVAL);
  memcpy(c + 44, &saved, sizeof saved);

  /* Valid call with a past deadline times out. */
  assert(p_lock(m) == 0);
  struct timespec past;
  assert(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
  past.tv_sec -= 1;
  assert(p_clockwait(c, m, 1, &past) == linux_of(ETIMEDOUT));
  assert(p_unlock(m) == 0);

  assert(p_cond_destroy(c) == 0);
  assert(p_mutex_destroy(m) == 0);
  free(m), free(c);
}

/* ------------------- (j2) strict cond clocks / slot clock / delta math */
static uint8_t *s_c, *s_m;
static _Atomic int s_go;

static void* s_signal_thread(void* arg) {
  (void)arg;
  sleep_ms(30);
  if (p_lock(s_m) == 0) {
    (void)p_cond_signal(s_c);
    (void)p_unlock(s_m);
  }
  atomic_store(&s_go, 1);
  return 0;
}

static void test_cond_clock_strict(void) {
  uint8_t* m = guest_obj();
  uint8_t* c = guest_obj();
  assert(p_mutex_init(m, 0) == 0);

  /* Only Linux CLOCK_REALTIME (0) and CLOCK_MONOTONIC (1) are accepted:
   * CPU-time, coarse, raw and boottime clocks are rejected with EINVAL. */
  uint32_t ca = 0;
  assert(p_cattr_init(&ca) == 0);
  for (int clk = 2; clk <= 7; ++clk) assert(p_cattr_setclock(&ca, clk) == EINVAL);
  assert(p_cattr_setclock(&ca, 0) == 0);
  assert(p_cattr_setclock(&ca, 1) == 0);
  int got = -1;
  assert(p_cattr_getclock(&ca, &got) == 0 && got == 1);

  /* Raw condattr encoding a guest clock 7 (CLOCK_BOOTTIME) is rejected by
   * cond_init and creates no shadow cond. */
  uint32_t bad_attr = 8; /* low byte = guest clock + 1 = 7 + 1 */
  assert(p_cond_init(c, &bad_attr) == EINVAL);
  int hc = -1;
  assert(shadow_cond_get_clock(c, &hc) == ENOENT);

  assert(p_cond_init(c, &ca) == 0); /* MONOTONIC slot clock */
  hc = -1;
  assert(shadow_cond_get_clock(c, &hc) == 0 && hc == slx_clock_to_host(1));

  struct timespec ts = {0, 0};
  for (int clk = 2; clk <= 7; ++clk) assert(p_clockwait(c, m, clk, &ts) == EINVAL);
  /* Guest tag overwritten with an unsupported clock (7): rejected too. */
  uint32_t saved_tag = 0;
  memcpy(&saved_tag, c + 44, sizeof saved_tag);
  const uint32_t bad_tag = 7;
  memcpy(c + 44, &bad_tag, sizeof bad_tag);
  assert(p_clockwait(c, m, 1, &ts) == EINVAL);

  /* Overwritten guest COND_TAG (says REALTIME) while the live slot is
   * MONOTONIC: clockwait must use the slot's host clock, not the tag, so a
   * past REALTIME deadline still times out immediately. */
  const uint32_t rt_tag = 0;
  memcpy(c + 44, &rt_tag, sizeof rt_tag);
  hc = -1;
  assert(shadow_cond_get_clock(c, &hc) == 0 && hc == slx_clock_to_host(1));
  struct timespec rt_past;
  assert(clock_gettime(CLOCK_REALTIME, &rt_past) == 0);
  rt_past.tv_sec -= 1;
  assert(p_lock(m) == 0);
  alarm(5); /* bound a regression that blocks until the far-off deadline */
  assert(p_clockwait(c, m, 0, &rt_past) == linux_of(ETIMEDOUT));
  alarm(0);
  struct timespec mono_past;
  assert(clock_gettime(CLOCK_MONOTONIC, &mono_past) == 0);
  mono_past.tv_sec -= 1;
  alarm(5);
  assert(p_clockwait(c, m, 1, &mono_past) == linux_of(ETIMEDOUT));
  alarm(0);
  assert(p_unlock(m) == 0);

  /* Extreme tv_sec values must not overflow the delta conversion: a far-past
   * deadline clamps to an immediate timeout; a far-future one stays valid and
   * still wakes on a signal. */
  memcpy(c + 44, &saved_tag, sizeof saved_tag); /* tag back to MONOTONIC */
  struct timespec extreme_past = {INT64_MIN, 0};
  assert(p_lock(m) == 0);
  alarm(5);
  assert(p_clockwait(c, m, 0, &extreme_past) == linux_of(ETIMEDOUT));
  alarm(0);
  assert(p_unlock(m) == 0);

  s_c = c;
  s_m = m;
  atomic_store(&s_go, 0);
  pthread_t th;
  assert(!pthread_create(&th, 0, s_signal_thread, 0));
  struct timespec extreme_future = {INT64_MAX / 2, 0};
  assert(p_lock(m) == 0);
  alarm(5);
  const int rc = p_clockwait(c, m, 0 /* REALTIME -> slot MONOTONIC */, &extreme_future);
  alarm(0);
  assert(rc == 0); /* woken by the signal, not an overflowed immediate timeout */
  assert(p_unlock(m) == 0);
  assert(!pthread_join(th, 0));
  assert(atomic_load(&s_go));

  assert(p_cond_destroy(c) == 0);
  assert(p_mutex_destroy(m) == 0);
  free(m), free(c);
}

/* ------------------------------------------ (k) tombstone compaction */
static void test_rehash_all_tombstones(void) {
  shadow_fill snap[3];
  shadow_fill_snapshot(snap);
  const shadow_fill base = snap[2]; /* rwlock, empty LIVE table */
  assert(base.live == 0);
  const uint32_t slots = base.slots;
  const uint32_t q = slots / 4;
  const uint32_t hi = (slots * 3) / 4;

  /* Fill to 75% LIVE so live+tomb >= 75% makes the trigger independent of
   * the 5 s rehash interval. */
  const uintptr_t kbase = 0x60000000ull;
  const uintptr_t kstep = 0x100;
  for (uint32_t i = 0; i < hi; ++i) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, kbase + i * kstep, 0);
    assert(h);
    assert(shadow_release(SHADOW_RWLOCK, kbase + i * kstep, h) == 0);
  }
  shadow_fill_snapshot(snap);
  assert(snap[2].live == hi);
  const uint32_t tomb_before = snap[2].tombstone;
  assert(tomb_before <= q);
  const uint32_t destroy_n = q - tomb_before;
  assert(destroy_n > 0 && destroy_n + 2 <= hi);
  const uint64_t rehashes_before = snap[2].rehashes;

  /* Hold a reference across the rehash: the slot's refcount and host pointer
   * must be preserved verbatim and the release must still succeed. */
  const uintptr_t keep_key = kbase + (hi - 1) * kstep;
  void* held = shadow_get(SHADOW_RWLOCK, keep_key);
  assert(held);

  for (uint32_t i = 0; i < destroy_n; ++i)
    assert(shadow_destroy(SHADOW_RWLOCK, kbase + i * kstep) == 0);

  shadow_fill_snapshot(snap);
  assert(snap[2].rehashes == rehashes_before + 1);
  assert(snap[2].tombstone == 0);
  assert(snap[2].live == hi - destroy_n);
  assert(snap[2].empty == slots - (hi - destroy_n));
  assert(shadow_get(SHADOW_RWLOCK, kbase) == 0); /* tombstoned key is gone */

  assert(shadow_destroy(SHADOW_RWLOCK, keep_key) == EBUSY); /* ref survived */
  assert(shadow_release(SHADOW_RWLOCK, keep_key, held) == 0);
  void* again = shadow_get(SHADOW_RWLOCK, keep_key);
  assert(again == held); /* host identity survived the rebuild */
  assert(shadow_release(SHADOW_RWLOCK, keep_key, again) == 0);

  for (uint32_t i = destroy_n; i < hi; ++i)
    assert(shadow_destroy(SHADOW_RWLOCK, kbase + i * kstep) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[2].live == 0);

  /* All-tombstones -> EMPTY: with no LIVE slots, grow the tombstone count to
   * the 75% trigger (or let the 5 s interval elapse) and verify compaction
   * resets every tombstone back to SS_EMPTY. */
  const uintptr_t pkey = 0x68000000ull;
  for (uint32_t i = 0; i < slots && snap[2].tombstone != 0; ++i) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, pkey + (uintptr_t)i * 0x10, 0);
    assert(h);
    assert(shadow_release(SHADOW_RWLOCK, pkey + (uintptr_t)i * 0x10, h) == 0);
    assert(shadow_destroy(SHADOW_RWLOCK, pkey + (uintptr_t)i * 0x10) == 0);
    shadow_fill_snapshot(snap);
  }
  assert(snap[2].live == 0);
  assert(snap[2].tombstone == 0);
  assert(snap[2].empty == slots);
}

static uintptr_t ret_key;
static void* ret_host;
static _Atomic int ret_err;

static void* ret_blocker_thread(void* arg) {
  (void)arg;
  uint8_t guest[40];
  memset(guest, 0, sizeof guest);
  guest[0] = 1; /* stray non-zero byte forces the unknown-layout log */
  void* h = shadow_get_or_insert(SHADOW_MUTEX, ret_key, guest);
  if (!h) { atomic_store(&ret_err, 1); return 0; }
  ret_host = h;
  if (shadow_release(SHADOW_MUTEX, ret_key, h) != 0) atomic_store(&ret_err, 1);
  return 0;
}

static void test_rehash_skip_while_retiring(void) {
  shadow_fill snap[3];
  shadow_fill_snapshot(snap);
  const shadow_fill base = snap[0]; /* mutex */
  assert(base.live == 0);
  const uint32_t slots = base.slots;
  const uint32_t q = slots / 4;
  const uint32_t hi = (slots * 3) / 4;
  assert(base.tombstone < q);

  const uintptr_t kbase = 0x30000000ull;
  const uintptr_t kstep = 0x40;
  for (uint32_t i = 0; i < hi; ++i) {
    void* h = shadow_get_or_insert(SHADOW_MUTEX, kbase + i * kstep, 0);
    assert(h);
    assert(shadow_release(SHADOW_MUTEX, kbase + i * kstep, h) == 0);
  }
  shadow_fill_snapshot(snap);
  assert(snap[0].live == hi);

  /* Park a create in RETIRING inside the unknown-layout log. */
  atomic_store(&g_block_unknown_mutex_log, 1);
  atomic_store(&g_unknown_mutex_log_entered, 0);
  atomic_store(&g_release_unknown_mutex_log, 0);
  atomic_store(&ret_err, 0);
  ret_key = 0x5f000000ull;
  ret_host = 0;
  pthread_t blocker;
  assert(!pthread_create(&blocker, 0, ret_blocker_thread, 0));
  for (int i = 0; i < 5000 && !atomic_load(&g_unknown_mutex_log_entered); ++i) sleep_ms(1);
  assert(atomic_load(&g_unknown_mutex_log_entered));
  shadow_fill_snapshot(snap);
  assert(snap[0].retiring >= 1);
  const uint32_t tomb_cur = snap[0].tombstone;
  assert(tomb_cur < q);
  const uint32_t destroy_n = q - tomb_cur;
  assert(destroy_n + 2 <= hi);

  for (uint32_t i = 0; i < destroy_n; ++i)
    assert(shadow_destroy(SHADOW_MUTEX, kbase + i * kstep) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].retiring >= 1);
  assert(snap[0].tombstone >= q);
  assert(snap[0].rehashes == base.rehashes); /* skipped while retiring */

  atomic_store(&g_release_unknown_mutex_log, 1);
  assert(!pthread_join(blocker, 0));
  atomic_store(&g_block_unknown_mutex_log, 0);
  assert(!atomic_load(&ret_err));
  assert(ret_host);
  shadow_fill_snapshot(snap);
  assert(snap[0].retiring == 0);
  assert(snap[0].rehashes == base.rehashes);
  const uint32_t live_join = snap[0].live;
  assert(live_join == hi - destroy_n + 1);

  /* One more destroy with retire == 0 triggers the compaction. */
  assert(shadow_destroy(SHADOW_MUTEX, kbase + destroy_n * kstep) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].rehashes == base.rehashes + 1);
  assert(snap[0].tombstone == 0);
  assert(snap[0].live == live_join - 1);
  assert(snap[0].empty == slots - (live_join - 1));

  /* The blocker's slot survived the rebuild. */
  void* hb = shadow_get(SHADOW_MUTEX, ret_key);
  assert(hb == ret_host);
  assert(shadow_release(SHADOW_MUTEX, ret_key, hb) == 0);

  for (uint32_t i = destroy_n + 1; i < hi; ++i)
    assert(shadow_destroy(SHADOW_MUTEX, kbase + i * kstep) == 0);
  assert(shadow_destroy(SHADOW_MUTEX, ret_key) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].live == 0);
}

/* ------------------------------------------ (l) provenance-safe eviction */
static void test_eviction_provenance(void) {
  shadow_fill snap[3];
  shadow_fill_snapshot(snap);
  const uint32_t slots = snap[0].slots;

  /* Synthetic buffer (guest_bytes != guest_key) with garbage guest bytes:
   * never marked evictable and never evicted. */
  uint8_t* synth_key = guest_obj();
  memset(synth_key, 0xAB, 40);
  uint8_t synth_bytes[40];
  memset(synth_bytes, 0, sizeof synth_bytes); /* valid normal kind in synthetic */
  void* sh = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)synth_key, synth_bytes);
  assert(sh);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)synth_key, sh) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 0);
  for (int i = 0; i < 4; ++i) (void)shadow_advance_epoch();
  assert(shadow_evict_idle_mutexes(slots, 64, 2) == 0);
  void* sh2 = shadow_get(SHADOW_MUTEX, (uintptr_t)synth_key);
  assert(sh2 == sh);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)synth_key, sh2) == 0);
  assert(shadow_destroy(SHADOW_MUTEX, (uintptr_t)synth_key) == 0);
  free(synth_key);

  /* Implicit all-zero guest bytes: evictable, not before min_idle_epochs,
   * evicted after it, and the next lock reconstructs cleanly. */
  uint8_t* imp_key = guest_obj(); /* all zero */
  void* ih = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)imp_key, (const void*)imp_key);
  assert(ih);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)imp_key, ih) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 1);
  (void)shadow_advance_epoch();
  assert(shadow_evict_idle_mutexes(slots, 64, 2) == 0); /* idle 1 < 2 */
  void* iv = shadow_get(SHADOW_MUTEX, (uintptr_t)imp_key);
  assert(iv == ih); /* still live, refreshes last_epoch */
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)imp_key, iv) == 0);
  (void)shadow_advance_epoch();
  (void)shadow_advance_epoch();
  assert(shadow_evict_idle_mutexes(slots, 64, 2) >= 1);
  assert(shadow_get(SHADOW_MUTEX, (uintptr_t)imp_key) == 0); /* tombstoned */
  assert(p_lock(imp_key) == 0);
  assert(p_unlock(imp_key) == 0);
  assert(p_mutex_destroy(imp_key) == 0);
  free(imp_key);

  /* Non-zero implicit guest buffer (recursive kind): not evictable. */
  uint8_t* rec_key = guest_obj();
  set_guest_kind(rec_key, 1);
  assert(p_lock(rec_key) == 0);
  assert(p_unlock(rec_key) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 0);
  for (int i = 0; i < 4; ++i) (void)shadow_advance_epoch();
  (void)shadow_evict_idle_mutexes(slots, 64, 2);
  void* rh = shadow_get(SHADOW_MUTEX, (uintptr_t)rec_key);
  assert(rh);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)rec_key, rh) == 0);
  assert(p_mutex_destroy(rec_key) == 0);
  free(rec_key);

  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 0);
  assert(snap[0].live == 0);
}

/* Fill the mutex table with tombstones up to target (evictable keys created
 * and destroyed sequentially; no eviction runs here). */
static int add_mutex_tombstones_until(uint32_t target, uint32_t slots) {
  if (slots == 0) return target == 0;
  shadow_fill snap[3];
  uint8_t* keys = aligned_alloc(64, (size_t)slots * 64);
  if (!keys) return 0;
  memset(keys, 0, (size_t)slots * 64);
  int ok = 0;
  for (uint32_t i = 0; i < slots; ++i) {
    shadow_fill_snapshot(snap);
    if (snap[0].tombstone >= target) { ok = 1; break; }
    uint8_t* k = keys + (size_t)i * 64;
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)k, (const void*)k);
    if (!h) break;
    if (shadow_release(SHADOW_MUTEX, (uintptr_t)k, h) != 0) break;
    if (shadow_destroy(SHADOW_MUTEX, (uintptr_t)k) != 0) break;
  }
  if (!ok) {
    shadow_fill_snapshot(snap);
    ok = snap[0].tombstone >= target;
  }
  free(keys);
  return ok;
}

static void test_rehash_resets_max_probe(void) {
  shadow_fill snap[3];
  shadow_fill_snapshot(snap);
  const uint32_t slots = snap[0].slots;
  const uint32_t q = slots / 4;
  assert(snap[0].live == 0);
  assert(add_mutex_tombstones_until(q, slots));
  shadow_fill_snapshot(snap);
  assert(snap[0].tombstone >= q);
  assert(snap[0].retiring == 0);
  const uint64_t rehashes_before = snap[0].rehashes;
  assert(shadow_evict_idle_mutexes(0, 0, 2) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].rehashes > rehashes_before);
  assert(snap[0].tombstone == 0);
  assert(snap[0].max_probe_len == 0);
  assert(snap[0].live + snap[0].retiring + snap[0].tombstone + snap[0].empty == slots);
}

/* ------------------------------------------------ (m) concurrent stress */
enum { STRESS_THREADS = 6, STRESS_ITERS = 1200 };
static uint8_t *st_shared_m, *st_cond_c, *st_cond_m, *st_idle;
static _Atomic int st_go, st_stop, st_err;
static _Atomic uint64_t st_evictions, st_evict_calls;

static void* stress_worker(void* arg) {
  (void)arg;
  while (!atomic_load(&st_go)) sleep_ms(1);
  for (int it = 0; it < STRESS_ITERS && !atomic_load(&st_err); ++it) {
    if (p_lock(st_shared_m) != 0 || p_unlock(st_shared_m) != 0) {
      atomic_store(&st_err, 1);
      break;
    }
    void* sc = shadow_get_or_insert(SHADOW_COND, (uintptr_t)st_cond_c, (const void*)st_cond_c);
    if (!sc) { atomic_store(&st_err, 1); break; }
    void* sm = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)st_cond_m, (const void*)st_cond_m);
    if (!sm) {
      shadow_release(SHADOW_COND, (uintptr_t)st_cond_c, sc);
      atomic_store(&st_err, 1);
      break;
    }
    if (shadow_release(SHADOW_MUTEX, (uintptr_t)st_cond_m, sm) != 0 ||
        shadow_release(SHADOW_COND, (uintptr_t)st_cond_c, sc) != 0) {
      atomic_store(&st_err, 1);
      break;
    }
    uint8_t* k = guest_obj();
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)k, (const void*)k);
    if (!h) { free(k); atomic_store(&st_err, 1); break; }
    if (shadow_release(SHADOW_MUTEX, (uintptr_t)k, h) != 0) {
      atomic_store(&st_err, 1);
      break; /* keep k alive so no address reuse while slot may be live */
    }
    const int rc = shadow_destroy(SHADOW_MUTEX, (uintptr_t)k);
    if (rc != 0 && rc != ENOENT) { /* never spurious EBUSY during eviction */
      atomic_store(&st_err, 1);
      break;
    }
    free(k);
  }
  return 0;
}

static void* stress_evictor(void* arg) {
  (void)arg;
  while (!atomic_load(&st_go)) sleep_ms(1);
  while (!atomic_load(&st_stop)) {
    (void)shadow_advance_epoch();
    const size_t n = shadow_evict_idle_mutexes(1024, 64, 2);
    atomic_fetch_add(&st_evictions, (uint64_t)n);
    atomic_fetch_add(&st_evict_calls, 1);
    sleep_ms(1);
  }
  return 0;
}

static void destroy_maybe_absent(shadow_kind kind, uint8_t* k) {
  const int rc = shadow_destroy(kind, (uintptr_t)k);
  assert(rc == 0 || rc == ENOENT);
}

static void test_eviction_stress(void) {
  shadow_fill snap[3];
  shadow_fill_snapshot(snap);
  const uint32_t slots = snap[0].slots;
  const uint32_t q = slots / 4;
  assert(snap[0].live == 0);
  const uint32_t prefill = q > 32 ? q - 32 : 0;
  assert(add_mutex_tombstones_until(prefill, slots));

  st_shared_m = guest_obj();
  st_cond_c = guest_obj();
  st_cond_m = guest_obj();
  st_idle = guest_obj();
  void* hi = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)st_idle, (const void*)st_idle);
  assert(hi);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)st_idle, hi) == 0);

  atomic_store(&st_go, 0);
  atomic_store(&st_stop, 0);
  atomic_store(&st_err, 0);
  atomic_store(&st_evictions, 0);
  atomic_store(&st_evict_calls, 0);
  pthread_t th[STRESS_THREADS], evth;
  assert(!pthread_create(&evth, 0, stress_evictor, 0));
  for (int i = 0; i < STRESS_THREADS; ++i)
    assert(!pthread_create(&th[i], 0, stress_worker, 0));
  atomic_store(&st_go, 1);
  for (int i = 0; i < STRESS_THREADS; ++i) assert(!pthread_join(th[i], 0));
  for (int i = 0; i < 500 && atomic_load(&st_evictions) == 0; ++i) sleep_ms(1);
  atomic_store(&st_stop, 1);
  assert(!pthread_join(evth, 0));
  assert(!atomic_load(&st_err));
  assert(atomic_load(&st_evict_calls) > 0);
  assert(atomic_load(&st_evictions) > 0);

  destroy_maybe_absent(SHADOW_MUTEX, st_shared_m);
  destroy_maybe_absent(SHADOW_COND, st_cond_c);
  destroy_maybe_absent(SHADOW_MUTEX, st_cond_m);
  destroy_maybe_absent(SHADOW_MUTEX, st_idle);
  free(st_shared_m), free(st_cond_c), free(st_cond_m), free(st_idle);

  shadow_fill_snapshot(snap);
  for (int i = 0; i < 3; ++i) {
    assert(snap[i].slots == slots);
    assert(snap[i].live + snap[i].retiring + snap[i].tombstone + snap[i].empty ==
           snap[i].slots);
  }
  assert(snap[0].live == 0);
  assert(snap[0].retiring == 0);

  /* Force one more rehash with no live slots: max_probe_len resets to 0. */
  assert(add_mutex_tombstones_until(q, slots));
  shadow_fill_snapshot(snap);
  assert(snap[0].tombstone >= q);
  const uint64_t rehashes_before = snap[0].rehashes;
  assert(shadow_evict_idle_mutexes(0, 0, 2) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].rehashes > rehashes_before);
  assert(snap[0].tombstone == 0);
  assert(snap[0].max_probe_len == 0);
  assert(snap[0].live == 0);
  assert(snap[0].empty == slots);
  assert(snap[0].live + snap[0].retiring + snap[0].tombstone + snap[0].empty == slots);
}

/* ------------------------------- (n) oversized eviction scan / slot reuse */
static void test_evict_scan_clamp(void) {
  shadow_fill base[3], snap[3];
  shadow_fill_snapshot(base);
  const uint32_t slots = base[0].slots;
  assert(slots > 0);
  assert(base[0].live == 0 && base[0].retiring == 0 && base[0].evictable == 0);

  enum { N = 100 };
  uint8_t* keys = aligned_alloc(64, (size_t)N * 64);
  assert(keys);
  memset(keys, 0, (size_t)N * 64);
  for (int i = 0; i < N; ++i) {
    uint8_t* k = keys + (size_t)i * 64;
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)k, (const void*)k);
    assert(h);
    assert(shadow_release(SHADOW_MUTEX, (uintptr_t)k, h) == 0);
  }
  for (int i = 0; i < 4; ++i) (void)shadow_advance_epoch();
  shadow_fill_snapshot(snap);
  assert(snap[0].live == (uint32_t)N);
  assert(snap[0].evictable == (uint32_t)N);

  /* max_scan far beyond SHADOW_SLOTS must behave as one pass: bounded by
   * max_evict, and the fill counters still add up exactly. */
  const size_t first = shadow_evict_idle_mutexes((size_t)slots * 4, 64, 2);
  assert(first == 64);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictions == base[0].evictions + (uint64_t)first);
  assert(snap[0].live == (uint32_t)(N - 64));
  assert(snap[0].evictable == (uint32_t)(N - 64));
  assert(snap[0].retiring == 0);
  assert(snap[0].tombstone == base[0].tombstone + (uint32_t)first);
  assert(snap[0].live + snap[0].retiring + snap[0].tombstone + snap[0].empty == slots);

  const size_t second = shadow_evict_idle_mutexes((size_t)slots * 4, 64, 2);
  assert(second == (size_t)(N - 64));
  shadow_fill_snapshot(snap);
  assert(snap[0].evictions == base[0].evictions + (uint64_t)N);
  assert(snap[0].live == 0);
  assert(snap[0].evictable == 0);
  assert(snap[0].retiring == 0);
  assert(snap[0].tombstone == base[0].tombstone + (uint32_t)N);
  assert(snap[0].live + snap[0].retiring + snap[0].tombstone + snap[0].empty == slots);
  free(keys);
}

/* Explicit recursive pthread_mutex_init at an address previously occupied by
 * an implicitly-created std::mutex (all-zero image): succeeds both when the
 * old slot was explicitly destroyed (before any eviction) and when it was
 * idle-evicted (after eviction); the new recursive mutex is non-evictable
 * (evictable == 0) and locks recursively twice without deadlocking. */
static void test_explicit_recursive_reinit(void) {
  shadow_fill snap[3];
  shadow_fill_snapshot(snap);
  const uint32_t slots = snap[0].slots;
  assert(snap[0].live == 0 && snap[0].retiring == 0 && snap[0].evictable == 0);
  uint32_t ga = 0;
  assert(p_mattr_init(&ga) == 0);
  assert(p_mattr_settype(&ga, 1) == 0); /* guest PTHREAD_MUTEX_RECURSIVE */

  /* Before eviction: implicit all-zero mutex created, then destroyed. */
  uint8_t* m1 = guest_obj(); /* all zero */
  assert(p_lock(m1) == 0);
  assert(p_unlock(m1) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 1);
  assert(p_mutex_destroy(m1) == 0);
  assert(shadow_get(SHADOW_MUTEX, (uintptr_t)m1) == 0); /* tombstone */

  assert(p_mutex_init(m1, &ga) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 0);
  assert(p_lock(m1) == 0);
  assert(p_lock(m1) == 0); /* recursive: second lock succeeds */
  assert(p_unlock(m1) == 0);
  assert(p_unlock(m1) == 0);
  for (int i = 0; i < 4; ++i) (void)shadow_advance_epoch();
  assert(shadow_evict_idle_mutexes(slots, 64, 2) == 0); /* not evictable */
  void* h1 = shadow_get(SHADOW_MUTEX, (uintptr_t)m1);
  assert(h1);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)m1, h1) == 0);
  assert(p_mutex_destroy(m1) == 0);
  free(m1);

  /* After eviction: implicit all-zero mutex created and idly evicted. */
  uint8_t* m2 = guest_obj();
  void* h2 = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)m2, (const void*)m2);
  assert(h2);
  assert(shadow_release(SHADOW_MUTEX, (uintptr_t)m2, h2) == 0);
  for (int i = 0; i < 4; ++i) (void)shadow_advance_epoch();
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 1);
  assert(shadow_evict_idle_mutexes(slots, 64, 2) == 1);
  assert(shadow_get(SHADOW_MUTEX, (uintptr_t)m2) == 0); /* evicted */

  assert(p_mutex_init(m2, &ga) == 0);
  shadow_fill_snapshot(snap);
  assert(snap[0].evictable == 0);
  assert(p_lock(m2) == 0);
  assert(p_lock(m2) == 0); /* recursive: second lock succeeds */
  assert(p_unlock(m2) == 0);
  assert(p_unlock(m2) == 0);
  for (int i = 0; i < 4; ++i) (void)shadow_advance_epoch();
  assert(shadow_evict_idle_mutexes(slots, 64, 2) == 0); /* not evictable */
  assert(p_mutex_destroy(m2) == 0);
  free(m2);
}

/* ------------------------------ (o) Phase-3 syscall/exit regression tests */
enum { LX_SYS_close = 3, LX_SYS_lseek = 8, LX_SYS_fcntl = 72, LX_SYS_openat = 257 };

static void test_syscall_signed_return(void) {
  long (*sc)(long, long, long, long, long, long, long) =
      (long (*)(long, long, long, long, long, long, long))resolve("syscall");
  assert(sc);

  /* int-returning shims must sign-extend -1 to long, not return 0xffffffff. */
  errno = 0;
  assert(sc(LX_SYS_close, -1, 0, 0, 0, 0, 0) == -1L);
  assert(errno == EBADF);

  g_openat_seen_path = 0;
  slx_verbose = 1;
  errno = 0;
  static const char missing[] = "/nonexistent/radio305/phase3-openat";
  assert(sc(LX_SYS_openat, AT_FDCWD, (long)(uintptr_t)missing, 0 /* O_RDONLY */, 0, 0, 0) == -1L);
  const int saved_errno = errno;
  slx_verbose = 0;
  assert(saved_errno == ENOENT);
  assert(g_openat_seen_path == missing);

  errno = 0;
  assert(sc(LX_SYS_fcntl, -1, 3 /* F_GETFL */, 0, 0, 0, 0) == -1L);
  assert(errno == EBADF);

  /* A >4 GiB lseek result must stay a full 64-bit offset. */
  atomic_store(&g_lseek_mock_value, 0x123456789LL);
  atomic_store(&g_lseek_mock, 1);
  assert(sc(LX_SYS_lseek, 3, 0, 0 /* SEEK_SET */, 0, 0, 0) == 0x123456789L);
  atomic_store(&g_lseek_mock, 0);
}

static _Atomic int g_key_dtor_calls;
static void* g_key_dtor_value;

static void test_key_destructor(void* v) {
  atomic_fetch_add(&g_key_dtor_calls, 1);
  g_key_dtor_value = v;
}

static void test_slx_run_thread_dtors(void) {
  int (*key_create)(pthread_key_t*, void*) =
      (int (*)(pthread_key_t*, void*))resolve("pthread_key_create");
  int (*key_delete)(pthread_key_t) = (int (*)(pthread_key_t))resolve("pthread_key_delete");
  int (*setspecific)(pthread_key_t, const void*) =
      (int (*)(pthread_key_t, const void*))resolve("pthread_setspecific");

  pthread_key_t key = 0;
  int expected = 0x1234;
  atomic_store(&g_key_dtor_calls, 0);
  g_key_dtor_value = 0;
  assert(key_create(&key, (void*)test_key_destructor) == 0);
  assert(setspecific(key, &expected) == 0);
  slx_run_thread_dtors();
  assert(atomic_load(&g_key_dtor_calls) == 1);
  assert(g_key_dtor_value == &expected);
  slx_run_thread_dtors(); /* value was cleared: destructor runs exactly once */
  assert(atomic_load(&g_key_dtor_calls) == 1);
  assert(key_delete(key) == 0);
}

static void test_abort_calls_trace_session_crash(void) {
  int fds[2];
  assert(pipe(fds) == 0);
  const pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(fds[0]);
    g_trace_crash_fd = fds[1];
    void (*abort_fn)(void) = (void (*)(void))resolve("abort");
    abort_fn();
    _exit(99);
  }
  close(fds[1]);
  g_trace_crash_fd = -1;
  int st = 0;
  assert(waitpid(pid, &st, 0) == pid);
  int sig = 0;
  const ssize_t got = read(fds[0], &sig, sizeof sig);
  close(fds[0]);
  assert(got == (ssize_t)sizeof sig);
  assert(sig == SIGABRT);
  assert(WIFEXITED(st));
  assert(WEXITSTATUS(st) == 134);
}

static int g_atexit_pipe_wr = -1;

static void atexit_handler_second(void* arg) {
  (void)arg;
  const char b = '2';
  const ssize_t n = write(g_atexit_pipe_wr, &b, 1);
  (void)n;
}

static void atexit_handler_first(void* arg) {
  (void)arg;
  const char b = '1';
  const ssize_t n = write(g_atexit_pipe_wr, &b, 1);
  (void)n;
  int (*cxa)(void*, void*, void*) = (int (*)(void*, void*, void*))resolve("__cxa_atexit");
  assert(cxa);
  /* Re-entering atexit from a running handler must not deadlock g_atexit_mx. */
  assert(cxa((void*)atexit_handler_second, 0, 0) == 0);
}

static void test_atexit_reentrant(void) {
  int fds[2];
  assert(pipe(fds) == 0);
  const pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(fds[0]);
    g_atexit_pipe_wr = fds[1];
    int (*cxa)(void*, void*, void*) = (int (*)(void*, void*, void*))resolve("__cxa_atexit");
    assert(cxa((void*)atexit_handler_first, 0, 0) == 0);
    void (*exit_fn)(int) = (void (*)(int))resolve("exit");
    alarm(5); /* bound a regression that deadlocks on the atexit lock */
    exit_fn(0);
    _exit(99);
  }
  close(fds[1]);
  int st = 0;
  assert(waitpid(pid, &st, 0) == pid);
  char buf[2] = {0, 0};
  const ssize_t got = read(fds[0], buf, sizeof buf);
  close(fds[0]);
  assert(WIFEXITED(st));
  assert(WEXITSTATUS(st) == 0);
  assert(got == (ssize_t)sizeof buf);
  assert(buf[0] == '1' && buf[1] == '2');
}

int main(void) {
  p_lock = (fn1_t)resolve("pthread_mutex_lock");
  p_unlock = (fn1_t)resolve("pthread_mutex_unlock");
  p_trylock = (fn1_t)resolve("pthread_mutex_trylock");
  p_mutex_destroy = (fn1_t)resolve("pthread_mutex_destroy");
  p_mutex_init = (fn2_t)resolve("pthread_mutex_init");
  p_timedlock = (int (*)(void*, const struct timespec*))resolve("pthread_mutex_timedlock");
  (void)p_timedlock;
  p_cond_init = (fn2_t)resolve("pthread_cond_init");
  p_cond_signal = (fn1_t)resolve("pthread_cond_signal");
  p_cond_broadcast = (fn1_t)resolve("pthread_cond_broadcast");
  p_cond_destroy = (fn1_t)resolve("pthread_cond_destroy");
  p_wait = (int (*)(void*, void*))resolve("pthread_cond_wait");
  p_timedwait = (cond_wait_t)resolve("pthread_cond_timedwait");
  p_clockwait = (int (*)(void*, void*, int, const struct timespec*))resolve("pthread_cond_clockwait");
  p_rwlock_init = (fn2_t)resolve("pthread_rwlock_init");
  p_rdlock = (fn1_t)resolve("pthread_rwlock_rdlock");
  p_wrlock = (fn1_t)resolve("pthread_rwlock_wrlock");
  p_tryrd = (fn1_t)resolve("pthread_rwlock_tryrdlock");
  p_trywr = (fn1_t)resolve("pthread_rwlock_trywrlock");
  p_rwunlock = (fn1_t)resolve("pthread_rwlock_unlock");
  p_rw_destroy = (fn1_t)resolve("pthread_rwlock_destroy");
  p_mattr_init = (attr1_t)resolve("pthread_mutexattr_init");
  p_mattr_settype = (attr_set_t)resolve("pthread_mutexattr_settype");
  p_cattr_init = (attr1_t)resolve("pthread_condattr_init");
  p_cattr_setclock = (attr_set_t)resolve("pthread_condattr_setclock");
  p_cattr_getclock = (attr_get_t)resolve("pthread_condattr_getclock");

  slx_shadow_sync_enabled = 0;
  test_disabled_passthrough();
  slx_shadow_sync_enabled = 1;
  test_static_types();
  test_cond_timedwait();
  test_broadcast();
  test_rwlock();
  test_capacity();
  test_concurrent_destroy();
  test_destroy_insert_reuse();
  test_fill_stats();
  test_cond_clock_query();
  test_cond_clockwait_validation();
  test_cond_clock_strict();
  test_rehash_all_tombstones();
  test_rehash_skip_while_retiring();
  test_eviction_provenance();
  test_rehash_resets_max_probe();
  test_eviction_stress();
  test_evict_scan_clamp();
  test_explicit_recursive_reinit();
  test_syscall_signed_return();
  test_slx_run_thread_dtors();
  test_abort_calls_trace_session_crash();
  test_atexit_reentrant();
  puts("shadow_sync_test: all cases passed");
  return 0;
}
