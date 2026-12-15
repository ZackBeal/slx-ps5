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

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------ slx stubs */
static slx_tcb t_tcb;
int slx_shadow_sync_enabled;
int slx_verbose;
int64_t slx_slow_ns;
_Atomic uint64_t slx_hb_tick;
slx_image g_img;
long slx_getdents64(int fd, void* buf, size_t n) { (void)fd, (void)buf, (void)n; return -1; }
const slx_shim slx_shims_sys[] = {{"", 0}};
const size_t slx_shims_sys_count = 0;
const slx_shim slx_shims_dl[] = {{"", 0}};
const size_t slx_shims_dl_count = 0;
const slx_shim slx_raw_imports[] = {{"", 0}};
const size_t slx_raw_imports_count = 0;

void slx_log(const char* fmt, ...) {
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
  (void)fn, (void)t, (void)a, (void)b, (void)c, (void)d;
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
  puts("shadow_sync_test: all cases passed");
  return 0;
}
