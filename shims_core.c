// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* slx batch 1: syscall(), threads, sysconf/clock ids, ctype tables, libatomic,
 * stdio + _FORTIFY_SOURCE variants. Linux constants come from the kernel/glibc
 * ABI (stable); host constants from the host headers. */
#define _GNU_SOURCE
#include <errno.h>
#include <ctype.h>
#include <locale.h>
#include <pthread.h>
#if __has_include(<pthread_np.h>)
#include <pthread_np.h>
#endif
#include <sched.h>
#include <semaphore.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#if __has_include(<sys/umtx.h>)
#include <sys/umtx.h> /* FreeBSD/PS5 futex backing; absent on glibc hosts */
#endif
#include <pwd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#if __has_include(<xlocale.h>)
#include <xlocale.h> /* FreeBSD/PS5; glibc declares the *_l functions in locale.h */
#endif
#include <unistd.h>

#include "shadow_sync.h"
#include "slx.h"
#include "shims.h"
#include "trace_session.h"

#if defined(__linux__) && !defined(SLX_PS5)
/* arc4random_buf only reached glibc in 2.36; the Linux host-test build
 * must not depend on it (FreeBSD/PS5 always have it). */
#include <sys/random.h>
static void slx_arc4random_buf(void* buf, size_t n) {
  uint8_t* p = (uint8_t*)buf;
  while (n) {
    const ssize_t r = getrandom(p, n, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      memset(p, 0, n);
      break;
    }
    p += (size_t)r, n -= (size_t)r;
  }
}
#define arc4random_buf slx_arc4random_buf
#endif

/* ------------------------------------------------------------------ clocks */
int slx_clock_to_host(int c) {
  switch (c) {
    case 0: return CLOCK_REALTIME;
    case 1: case 4: case 7: return CLOCK_MONOTONIC; /* MONOTONIC, _RAW, BOOTTIME */
    case 2: return CLOCK_PROCESS_CPUTIME_ID;
    case 3: return CLOCK_THREAD_CPUTIME_ID;
#ifdef CLOCK_REALTIME_FAST
    case 5: return CLOCK_REALTIME_FAST;
#else
    case 5: return CLOCK_REALTIME_COARSE; /* glibc name for the same idea */
#endif
#ifdef CLOCK_MONOTONIC_FAST
    case 6: return CLOCK_MONOTONIC_FAST;
#else
    case 6: return CLOCK_MONOTONIC_COARSE;
#endif
    default: return -1;
  }
}
/* Map a host clock id back to the Linux guest clock whose conversion matches. */
static int guest_clock_from_host(int host_clock) {
  for (int c = 0; c <= 7; ++c) {
    if (slx_clock_to_host(c) == host_clock) return c;
  }
  return 0; /* CLOCK_REALTIME */
}
static int s_clock_gettime(int c, struct timespec* ts) {
  const int h = slx_clock_to_host(c);
  if (h < 0) { errno = EINVAL; return -1; }
  return clock_gettime(h, ts);
}

/* ------------------------------------------------------------------ syscall() */
/* SLX_FUTEX_STATS: counters, logged every 5 s, to spot lost wakeups */
static uint64_t g_fx_wait, g_fx_wait_to, g_fx_timeout, g_fx_wake, g_fx_woken, g_fx_mismatch;
/* Build the host-thread signal mask: block async signals but keep the
 * synchronous fault signals unblocked for crash reporting. */
static void async_signal_set(sigset_t* set) {
  (void)sigfillset(set);
  (void)sigdelset(set, SIGSEGV);
  (void)sigdelset(set, SIGBUS);
  (void)sigdelset(set, SIGILL);
  (void)sigdelset(set, SIGFPE);
  (void)sigdelset(set, SIGABRT);
  (void)sigdelset(set, SIGTRAP);
}
static void* fx_stats(void* a) {
  sigset_t set;
  async_signal_set(&set);
  (void)pthread_sigmask(SIG_BLOCK, &set, 0);
  (void)a;
  for (;;) {
    sleep(5);
    slx_log("futex: waits %llu (with timeout %llu, timed out %llu, value changed %llu), wakes %llu (woke %llu)",
            (unsigned long long)g_fx_wait, (unsigned long long)g_fx_wait_to, (unsigned long long)g_fx_timeout,
            (unsigned long long)g_fx_mismatch, (unsigned long long)g_fx_wake, (unsigned long long)g_fx_woken);
  }
  return 0;
}
static long futex(uint32_t* uaddr, int op, uint32_t val, const struct timespec* to, uint32_t val3) {
  static int stats = -1;
  if (stats < 0) {
    stats = getenv("SLX_FUTEX_STATS") != NULL;
    if (stats) {
      /* Block async signals in the parent around pthread_create so the child
       * inherits the blocked mask from instruction 0, then restore ours. */
      sigset_t set, old;
      async_signal_set(&set);
      const int masked = (pthread_sigmask(SIG_BLOCK, &set, &old) == 0);
      pthread_t th;
      if (pthread_create(&th, 0, fx_stats, 0) == 0) pthread_detach(th);
      if (masked) (void)pthread_sigmask(SIG_SETMASK, &old, 0);
    }
  }
  const int cmd = op & 0x7f, realtime = op & 256;
#if !defined(__FreeBSD__) && !defined(SLX_PS5)
  /* glibc host build (host tests): there is no _umtx_op backing here and
   * host threads never take this guest path. FreeBSD/PS5 keep the code
   * below unchanged. */
  (void)cmd, (void)realtime, (void)uaddr, (void)val, (void)to, (void)val3;
  slx_log("futex op %d not supported on this host build", op);
  errno = ENOSYS;
  return -1;
#else
  switch (cmd) {
    case 0: case 9: { /* FUTEX_WAIT (relative, monotonic), FUTEX_WAIT_BITSET (absolute) */
      __atomic_add_fetch(&g_fx_wait, 1, __ATOMIC_RELAXED);
      if (to) __atomic_add_fetch(&g_fx_wait_to, 1, __ATOMIC_RELAXED);
      if (__atomic_load_n(uaddr, __ATOMIC_SEQ_CST) != val) { __atomic_add_fetch(&g_fx_mismatch, 1, __ATOMIC_RELAXED); errno = EAGAIN; return -1; }
      struct _umtx_time ut;
      void* tp = 0;
      void* tsz = 0;
      if (to) {
        memset(&ut, 0, sizeof ut);
        ut._timeout = *to;
        ut._flags = cmd == 9 ? UMTX_ABSTIME : 0;
        ut._clockid = realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
        tp = &ut;
        tsz = (void*)(uintptr_t)sizeof ut;
      }
      const int r = _umtx_op(uaddr, UMTX_OP_WAIT_UINT_PRIVATE, val, tsz, tp);
      if (r == -1 && errno == ETIMEDOUT) { __atomic_add_fetch(&g_fx_timeout, 1, __ATOMIC_RELAXED); return -1; }
      if (r == -1 && errno == EINTR) return -1;
      return 0;
    }
    case 1: case 10: /* FUTEX_WAKE, FUTEX_WAKE_BITSET */
      (void)val3;
      {
        __atomic_add_fetch(&g_fx_wake, 1, __ATOMIC_RELAXED);
        const int r = _umtx_op(uaddr, UMTX_OP_WAKE_PRIVATE, val, 0, 0);
        if (r > 0) __atomic_add_fetch(&g_fx_woken, (uint64_t)r, __ATOMIC_RELAXED);
        return r == -1 ? -1 : r; /* Linux returns the number woken */
      }
    default:
      slx_log("futex op %d not supported", op);
      errno = ENOSYS;
      return -1;
  }
#endif
}

struct linux_stat; /* defined in shims_sys.c; only pointers cross here */
static long s_syscall(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
  (void)a6;
  switch (n) {
    case 39: return getpid();
#ifdef __FreeBSD__
    case 186: return pthread_getthreadid_np(); /* gettid */
#elif defined(__linux__) && defined(SYS_gettid)
    case 186: return syscall(SYS_gettid); /* host test build */
#else
    case 186: return getpid();
#endif
    case 202: return futex((uint32_t*)a1, (int)a2, (uint32_t)a3, (const struct timespec*)a4, (uint32_t)a6);
    case 228: return s_clock_gettime((int)a1, (struct timespec*)a2);
    case 318: arc4random_buf((void*)a1, (size_t)a2); return a2; /* getrandom */
    case 324: case 334: errno = ENOSYS; return -1;                /* membarrier, rseq: optional */
    /* plain file calls some code makes through syscall(): reuse the import shims. Each one
     * has its real prototype and gets its arguments at their own width; a missing shim is
     * ENOSYS. The result is promoted to long, so -1 stays -1. */
    case 0: {
      ssize_t (*fn)(int, void*, size_t) = (ssize_t (*)(int, void*, size_t))slx_find_impl("read");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((int)a1, (void*)a2, (size_t)a3);
    }
    case 1: {
      ssize_t (*fn)(int, const void*, size_t) = (ssize_t (*)(int, const void*, size_t))slx_find_impl("write");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((int)a1, (const void*)a2, (size_t)a3);
    }
    case 2: {
      int (*fn)(const char*, int, ...) = (int (*)(const char*, int, ...))slx_find_impl("open");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((const char*)a1, (int)a2, (int)a3);
    }
    case 3: {
      int (*fn)(int) = (int (*)(int))slx_find_impl("close");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((int)a1);
    }
    case 4: {
      int (*fn)(const char*, struct linux_stat*) = (int (*)(const char*, struct linux_stat*))slx_find_impl("stat");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((const char*)a1, (struct linux_stat*)a2);
    }
    case 5: {
      int (*fn)(int, struct linux_stat*) = (int (*)(int, struct linux_stat*))slx_find_impl("fstat");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((int)a1, (struct linux_stat*)a2);
    }
    case 6: {
      int (*fn)(const char*, struct linux_stat*) = (int (*)(const char*, struct linux_stat*))slx_find_impl("lstat");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((const char*)a1, (struct linux_stat*)a2);
    }
    case 8: {
      off_t (*fn)(int, off_t, int) = (off_t (*)(int, off_t, int))slx_find_impl("lseek");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((int)a1, (off_t)a2, (int)a3);
    }
    case 72: {
      int (*fn)(int, int, ...) = (int (*)(int, int, ...))slx_find_impl("fcntl");
      if (!fn) { errno = ENOSYS; return -1; }
      return (long)fn((int)a1, (int)a2, (long)a3);
    }
    case 257: { /* Soloist: openat(dirfd, path, flags, mode) */
      int (*fn)(int, const char*, int, ...) = (int (*)(int, const char*, int, ...))slx_find_impl("openat");
      if (!fn) { errno = ENOSYS; return -1; }
      const int r = fn((int)a1, (const char*)a2, (int)a3, (int)a4);
      if (r < 0 && slx_verbose) {
        const int e = errno; /* the log call must not clobber the failure's errno */
        slx_log("raw openat(%d, %s, %#lx) failed: errno %d", (int)a1, (const char*)a2, a3, e);
        errno = e;
      }
      return (long)r;
    }
    case 217: return slx_getdents64((int)a1, (void*)a2, (size_t)a3);
    default:
      slx_log("syscall(%ld, %lx, %lx, %lx, ...) not supported", n, a1, a2, a3);
      (void)a4, (void)a5;
      errno = ENOSYS;
      return -1;
  }
}
static ssize_t s_getrandom(void* buf, size_t len, unsigned flags) {
  (void)flags;
  arc4random_buf(buf, len);
  return (ssize_t)len;
}

/* ------------------------------------------------------------------ sysconf */
static long s_sysconf(int name) {
  int h;
  switch (name) {
    case 0: h = _SC_ARG_MAX; break;
    case 1: h = _SC_CHILD_MAX; break;
    case 2: h = _SC_CLK_TCK; break;
    case 3: h = _SC_NGROUPS_MAX; break;
    case 4: h = _SC_OPEN_MAX; break;
    case 30: h = _SC_PAGESIZE; break;
    case 69: h = _SC_GETGR_R_SIZE_MAX; break;
    case 70: h = _SC_GETPW_R_SIZE_MAX; break;
    case 83: h = _SC_NPROCESSORS_CONF; break;
    case 84: h = _SC_NPROCESSORS_ONLN; break;
    case 85: h = _SC_PHYS_PAGES; break;
    case 180: return 64; /* _SC_LEVEL1_DCACHE_LINESIZE */
    default:
      slx_log("sysconf(%d) unknown", name);
      errno = EINVAL;
      return -1;
  }
  return sysconf(h);
}

/* ------------------------------------------------------------------ threads */
/* pthread functions return error numbers directly (not via errno): translate them */
#define LE(x) slx_errno_to_linux(x)
/* Linux pthread_mutexattr_t / pthread_condattr_t are 4 bytes; keep our own
 * encoding in them and build host attributes when the object is initialised. */
enum { MA_TYPE = 0x3, MA_PSHARED = 0x10, MA_ROBUST = 0x20 };
static int s_pthread_mutexattr_init(uint32_t* a) { *a = 0; return 0; }
static int s_pthread_mutexattr_destroy(uint32_t* a) { (void)a; return 0; }
static int s_pthread_mutexattr_settype(uint32_t* a, int t) {
  if (t < 0 || t > 3) return EINVAL;
  *a = (*a & ~MA_TYPE) | (uint32_t)t;
  return 0;
}
static int s_pthread_mutexattr_setpshared(uint32_t* a, int p) {
  *a = p ? (*a | MA_PSHARED) : (*a & ~MA_PSHARED);
  return 0;
}
static int s_pthread_mutexattr_setrobust(uint32_t* a, int r) {
  *a = r ? (*a | MA_ROBUST) : (*a & ~MA_ROBUST);
  return 0;
}
static int s_pthread_mutex_init(pthread_mutex_t* m, const uint32_t* a) {
  if (slx_shadow_sync_enabled) {
    /* Shadow host object keyed by m; the guest bytes are left untouched.
     * Encode the Linux kind at offset 16 for shadow_sync's byte scan.
     * Robust/pshared attrs are dropped (no fork/shm here), as below. */
    uint32_t kind = 0;
    if (a) {
      kind = *a & MA_TYPE;
      if (*a & (MA_PSHARED | MA_ROBUST)) slx_log("shadow: dropping unsupported attrs");
    }
    /* A stale implicit normal mutex can share this address after free/reuse.
     * Destroy it before inserting the explicitly typed mutex below. */
    const int drc = shadow_destroy(SHADOW_MUTEX, (uintptr_t)m);
    if (drc != 0 && drc != ENOENT) return LE(drc);
    uint8_t buf[40];
    memset(buf, 0, sizeof buf);
    memcpy(buf + 16, &kind, sizeof kind);
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)m, buf);
    if (!h) return LE(errno ? errno : ENOMEM);
    shadow_release(SHADOW_MUTEX, (uintptr_t)m, h); /* creation ref: slot stays LIVE */
    return 0;
  }
  if (!a) return pthread_mutex_init(m, 0);
  pthread_mutexattr_t h;
  pthread_mutexattr_init(&h);
  static const int types[] = {PTHREAD_MUTEX_NORMAL, PTHREAD_MUTEX_RECURSIVE, PTHREAD_MUTEX_ERRORCHECK,
                              PTHREAD_MUTEX_NORMAL};
  pthread_mutexattr_settype(&h, types[*a & MA_TYPE]);
  /* process-shared and robust are not needed without fork()/shm: stay private */
  const int r = pthread_mutex_init(m, &h);
  pthread_mutexattr_destroy(&h);
  return r;
}
static int s_pthread_mutex_consistent(pthread_mutex_t* m) { (void)m; return 0; }
static int s_pthread_mutex_destroy(pthread_mutex_t* m) {
  if (slx_shadow_sync_enabled) {
    const int r = shadow_destroy(SHADOW_MUTEX, (uintptr_t)m);
    return r == ENOENT ? 0 : LE(r); /* never created: nothing to destroy */
  }
  return LE(pthread_mutex_destroy(m));
}

/* condattr: bits 0..7 Linux clock id + 1, bit 8 pshared */
static int cond_clock_valid(int c) { return c == 0 || c == 1; } /* CLOCK_REALTIME or CLOCK_MONOTONIC only */
static int s_pthread_condattr_init(uint32_t* a) { *a = 0; return 0; }
static int s_pthread_condattr_destroy(uint32_t* a) { (void)a; return 0; }
static int s_pthread_condattr_setclock(uint32_t* a, int c) {
  if (!cond_clock_valid(c)) return EINVAL;
  *a = (*a & ~0xffu) | (uint32_t)(c + 1);
  return 0;
}
/* The guest condattr_t is our uint32 encoding above, so getclock simply
 * decodes it (the host pthread_condattr_getclock cannot read it). */
static int s_pthread_condattr_getclock(const uint32_t* a, int* c) {
  *c = a && (*a & 0xff) ? (int)(*a & 0xff) - 1 : 0; /* 0 = CLOCK_REALTIME */
  return 0;
}
/* Linux pthread_cond_t is 48 bytes, the host uses the first 8: remember the
 * clock at the end for pthread_cond_clockwait(). */
#define COND_TAG(c) ((uint32_t*)((uint8_t*)(c) + 40))
static int s_pthread_cond_init(pthread_cond_t* c, const uint32_t* a) {
  int lc = a && (*a & 0xff) ? (int)(*a & 0xff) - 1 : 0;
  if (!cond_clock_valid(lc)) return EINVAL;
  if (slx_shadow_sync_enabled) {
    /* If a LIVE shadow cond already exists at c, keep the guest clock tag
     * consistent with the host clock it was actually created with instead
     * of overwriting the tag with a mismatching requested clock. */
    int host_clock = -1;
    if (shadow_cond_get_clock(c, &host_clock) == 0 &&
        slx_clock_to_host(lc) != host_clock)
      lc = guest_clock_from_host(host_clock);
    /* Pass the decoded guest clock (the getclock value) to shadow_sync
     * via the same tag layout COND_TAG writes below. */
    uint8_t buf[48];
    uint32_t tag[2];
    memset(buf, 0, sizeof buf);
    tag[0] = 0x51c0u;
    tag[1] = (uint32_t)lc;
    memcpy(buf + 40, tag, sizeof tag);
    void* h = shadow_get_or_insert(SHADOW_COND, (uintptr_t)c, buf);
    if (!h) return LE(errno ? errno : ENOMEM);
    shadow_release(SHADOW_COND, (uintptr_t)c, h); /* creation ref: slot stays LIVE */
    /* Re-check after insert: another thread may have won a create race with
     * a different clock. The guest tag must match the live host object. */
    if (shadow_cond_get_clock(c, &host_clock) == 0 &&
        slx_clock_to_host(lc) != host_clock)
      lc = guest_clock_from_host(host_clock);
    COND_TAG(c)[0] = 0x51c0u;
    COND_TAG(c)[1] = (uint32_t)lc;
    return 0;
  }
  pthread_condattr_t h;
  pthread_condattr_init(&h);
  pthread_condattr_setclock(&h, slx_clock_to_host(lc));
  const int r = pthread_cond_init(c, &h);
  pthread_condattr_destroy(&h);
  COND_TAG(c)[0] = 0x51c0u;
  COND_TAG(c)[1] = (uint32_t)lc;
  return r;
}
/* Shadow cond+mutex for wait-style calls: cond first, then mutex, and
 * release in reverse order (mutex, then cond) after the host call. */
static int shadow_acquire_cond_mutex(pthread_cond_t* c, pthread_mutex_t* m, void** sc, void** sm) {
  *sc = shadow_get_or_insert(SHADOW_COND, (uintptr_t)c, (const void*)c);
  if (!*sc) return errno ? errno : ENOMEM;
  *sm = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)m, (const void*)m);
  if (!*sm) {
    const int e = errno ? errno : ENOMEM;
    shadow_release(SHADOW_COND, (uintptr_t)c, *sc);
    return e;
  }
  return 0;
}
static void shadow_release_cond_mutex(pthread_cond_t* c, pthread_mutex_t* m, void* sc, void* sm) {
  shadow_release(SHADOW_MUTEX, (uintptr_t)m, sm);
  shadow_release(SHADOW_COND, (uintptr_t)c, sc);
}
static int s_pthread_cond_destroy(pthread_cond_t* c) {
  if (slx_shadow_sync_enabled) {
    const int r = shadow_destroy(SHADOW_COND, (uintptr_t)c);
    return r == ENOENT ? 0 : LE(r);
  }
  return LE(pthread_cond_destroy(c));
}
static int s_pthread_cond_signal(pthread_cond_t* c) {
  if (slx_shadow_sync_enabled) {
    void* sc = shadow_get_or_insert(SHADOW_COND, (uintptr_t)c, (const void*)c);
    if (!sc) return LE(errno ? errno : ENOMEM);
    const int r = pthread_cond_signal((pthread_cond_t*)sc);
    shadow_release(SHADOW_COND, (uintptr_t)c, sc);
    return LE(r);
  }
  return LE(pthread_cond_signal(c));
}
static int s_pthread_cond_broadcast(pthread_cond_t* c) {
  if (slx_shadow_sync_enabled) {
    void* sc = shadow_get_or_insert(SHADOW_COND, (uintptr_t)c, (const void*)c);
    if (!sc) return LE(errno ? errno : ENOMEM);
    const int r = pthread_cond_broadcast((pthread_cond_t*)sc);
    shadow_release(SHADOW_COND, (uintptr_t)c, sc);
    return LE(r);
  }
  return LE(pthread_cond_broadcast(c));
}
/* Cond timeout diagnostic (rate-limited): a timed wait that expires may mean
 * the host cond clock differs from the guest tag clock, waiting until a
 * far-off deadline. Log the first 10 timeouts per run only. */
static void log_cond_timeout(pthread_cond_t* c, int guest_clock, int host_clock,
                             const struct timespec* deadline, const struct timespec* entry_ts, int rc) {
  static uint64_t n;
  if (__atomic_add_fetch(&n, 1, __ATOMIC_RELAXED) > 10) return;
  struct timespec exit_ts;
  clock_gettime(host_clock, &exit_ts);
  const int64_t elapsed_ns = (int64_t)(exit_ts.tv_sec - entry_ts->tv_sec) * 1000000000ll +
                             (int64_t)(exit_ts.tv_nsec - entry_ts->tv_nsec);
  slx_log("shadow: cond_timedwait TIMEOUT c=0x%p guest_tag_clock=%d host_clock=%d deadline=%ld.%09ld elapsed_ns=%ld rc=%d",
          (void*)c, guest_clock, host_clock,
          deadline ? (long)deadline->tv_sec : 0L, deadline ? (long)deadline->tv_nsec : 0L,
          (long)elapsed_ns, rc);
}
/* Overflow-safe (later - earlier) in nanoseconds clamped to int64_t: the
 * seconds delta is bounded before multiplying by 1e9 so extreme tv_sec
 * values cannot overflow signed int64. */
static int64_t timespec_delta_ns_clamped(const struct timespec* later, const struct timespec* earlier) {
  const int64_t max_s = (INT64_MAX - 999999999ll) / 1000000000ll;
  const int64_t nsec_diff = (int64_t)later->tv_nsec - (int64_t)earlier->tv_nsec;
  if (later->tv_sec >= earlier->tv_sec) {
    const uint64_t ds = (uint64_t)later->tv_sec - (uint64_t)earlier->tv_sec;
    if (ds > (uint64_t)max_s) return INT64_MAX;
    return (int64_t)ds * 1000000000ll + nsec_diff;
  }
  const uint64_t ds = (uint64_t)earlier->tv_sec - (uint64_t)later->tv_sec;
  if (ds > (uint64_t)max_s) return INT64_MIN;
  return -((int64_t)ds * 1000000000ll) + nsec_diff;
}
static int s_pthread_cond_clockwait(pthread_cond_t* c, pthread_mutex_t* m, int clk, const struct timespec* abst) {
  const int own = COND_TAG(c)[0] == 0x51c0u ? (int)COND_TAG(c)[1] : 0;
  if (!cond_clock_valid(clk) || !cond_clock_valid(own) || !abst ||
      abst->tv_nsec < 0 || abst->tv_nsec >= 1000000000L)
    return EINVAL;
  const int hclk = slx_clock_to_host(clk);
  const int hown = slx_clock_to_host(own);
  if (hclk < 0 || hown < 0) return EINVAL;
  if (slx_shadow_sync_enabled) {
    void *sc, *sm;
    const int e = shadow_acquire_cond_mutex(c, m, &sc, &sm);
    if (e) return LE(e);
    /* Use the live slot's actual host clock: the guest COND_TAG is advisory
     * and an overwritten tag must never mismatch the host cond. Fall back to
     * the tag clock only if the slot lookup reports ENOENT. */
    int target_host = hown;
    int slot_clock = -1;
    const int slot_rc = shadow_cond_get_clock(c, &slot_clock);
    if (slot_rc == 0) target_host = slot_clock;
    else if (slot_rc != ENOENT) {
      shadow_release_cond_mutex(c, m, sc, sm);
      return LE(slot_rc);
    }
    const struct timespec* wait_t = abst;
    struct timespec now_a, now_b, t;
    if (hclk != target_host) {
      if (clock_gettime(hclk, &now_a) != 0 || clock_gettime(target_host, &now_b) != 0) {
        shadow_release_cond_mutex(c, m, sc, sm);
        return EINVAL;
      }
      int64_t d = timespec_delta_ns_clamped(abst, &now_a);
      if (d < 0) d = 0;
      const int64_t ns = (int64_t)now_b.tv_nsec + d % 1000000000ll;
      t.tv_sec = now_b.tv_sec + d / 1000000000ll + ns / 1000000000ll;
      t.tv_nsec = (long)(ns % 1000000000ll);
      wait_t = &t;
    }
    struct timespec entry_ts;
    if (clock_gettime(target_host, &entry_ts) != 0) {
      shadow_release_cond_mutex(c, m, sc, sm);
      return EINVAL;
    }
    const int r = pthread_cond_timedwait((pthread_cond_t*)sc, (pthread_mutex_t*)sm, wait_t);
    if (r == ETIMEDOUT) log_cond_timeout(c, own, target_host, wait_t, &entry_ts, r);
    shadow_release_cond_mutex(c, m, sc, sm);
    return LE(r);
  }
  if (hclk == hown) return LE(pthread_cond_timedwait(c, m, abst));
  struct timespec now_a, now_b, t;
  if (clock_gettime(hclk, &now_a) != 0 || clock_gettime(hown, &now_b) != 0) return EINVAL;
  int64_t d = timespec_delta_ns_clamped(abst, &now_a);
  if (d < 0) d = 0;
  const int64_t ns = (int64_t)now_b.tv_nsec + d % 1000000000ll;
  t.tv_sec = now_b.tv_sec + d / 1000000000ll + ns / 1000000000ll;
  t.tv_nsec = (long)(ns % 1000000000ll);
  return LE(pthread_cond_timedwait(c, m, &t));
}
static int s_pthread_cond_timedwait(pthread_cond_t* c, pthread_mutex_t* m, const struct timespec* t) {
  if (slx_shadow_sync_enabled) {
    void *sc, *sm;
    const int e = shadow_acquire_cond_mutex(c, m, &sc, &sm);
    if (e) return LE(e);
    const int guest_clock = COND_TAG(c)[0] == 0x51c0u ? (int)COND_TAG(c)[1] : 0;
    int host_clock = slx_clock_to_host(guest_clock);
    if (host_clock < 0) host_clock = CLOCK_REALTIME;
    struct timespec entry_ts;
    clock_gettime(host_clock, &entry_ts);
    const int r = pthread_cond_timedwait((pthread_cond_t*)sc, (pthread_mutex_t*)sm, t);
    if (r == ETIMEDOUT) log_cond_timeout(c, guest_clock, host_clock, t, &entry_ts, r);
    shadow_release_cond_mutex(c, m, sc, sm);
    return LE(r);
  }
  return LE(pthread_cond_timedwait(c, m, t));
}
static int s_pthread_cond_wait(pthread_cond_t* c, pthread_mutex_t* m) {
  if (slx_shadow_sync_enabled) {
    void *sc, *sm;
    const int e = shadow_acquire_cond_mutex(c, m, &sc, &sm);
    if (e) return LE(e);
    const int r = pthread_cond_wait((pthread_cond_t*)sc, (pthread_mutex_t*)sm);
    shadow_release_cond_mutex(c, m, sc, sm);
    return LE(r);
  }
  return LE(pthread_cond_wait(c, m));
}
/* Also declared by <pthread.h> where visible; the redeclaration is harmless
 * and covers SDK headers that hide it behind feature macros. */
int pthread_mutex_timedlock(pthread_mutex_t*, const struct timespec*);
/* Diagnostic ARG event BEFORE the host call (even for a NULL/garbage mutex:
 * no early return, so the crash reproduces on the diagnostic path). */
#define MUTEX_ARG(m) do { \
    slx_tcb* t = slx_cur(); \
    trace_session_arg(t ? (uint16_t)t->idx : 0, (uintptr_t)(m), \
                      t && t->depth && t->depth <= (uint64_t)SLX_SIDE_STACK \
                        ? (uintptr_t)t->side[(unsigned)t->depth - 1] : 0); \
  } while (0)
/* Each shadow op holds a table reference across the host call (released
 * afterwards), so a concurrent destroy sees EBUSY instead of freeing the
 * host object under a waiter or holder. */
/* Lock-held-ref discipline: on a successful lock/trylock/timedlock we KEEP
 * the table ref the get call took, so a concurrent destroy sees EBUSY while
 * a thread is inside the critical section. unlock drops two refs on success
 * (one for its own get, one from the matching lock); on failure drops one. */
static int s_pthread_mutex_lock(pthread_mutex_t* m) {
  MUTEX_ARG(m);
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)m, (const void*)m);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int r = pthread_mutex_lock((pthread_mutex_t*)h);
    if (r) shadow_release(SHADOW_MUTEX, (uintptr_t)m, h); /* keep ref iff lock held */
    return LE(r);
  }
  return LE(pthread_mutex_lock(m));
}
static int s_pthread_mutex_trylock(pthread_mutex_t* m) {
  MUTEX_ARG(m);
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)m, (const void*)m);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int r = pthread_mutex_trylock((pthread_mutex_t*)h);
    if (r) shadow_release(SHADOW_MUTEX, (uintptr_t)m, h);
    return LE(r);
  }
  return LE(pthread_mutex_trylock(m));
}
static int s_pthread_mutex_unlock(pthread_mutex_t* m) {
  MUTEX_ARG(m);
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get(SHADOW_MUTEX, (uintptr_t)m); /* unlock-of-unknown is EPERM, not create */
    if (!h) return LE(EPERM);
    const int r = pthread_mutex_unlock((pthread_mutex_t*)h);
    shadow_release(SHADOW_MUTEX, (uintptr_t)m, h); /* balance the get */
    if (!r) shadow_release(SHADOW_MUTEX, (uintptr_t)m, h); /* drop lock-held ref */
    return LE(r);
  }
  return LE(pthread_mutex_unlock(m));
}
static int s_pthread_mutex_timedlock(pthread_mutex_t* m, const struct timespec* abst) {
  MUTEX_ARG(m);
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_MUTEX, (uintptr_t)m, (const void*)m);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int r = pthread_mutex_timedlock((pthread_mutex_t*)h, abst);
    if (r) shadow_release(SHADOW_MUTEX, (uintptr_t)m, h);
    return LE(r);
  }
  return LE(pthread_mutex_timedlock(m, abst));
}
/* Same lock-held-ref discipline as mutex: successful lock keeps the get's
 * ref so destroy sees EBUSY until unlock. */
static int s_pthread_rwlock_rdlock(pthread_rwlock_t* r) {
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, (uintptr_t)r, (const void*)r);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int v = pthread_rwlock_rdlock((pthread_rwlock_t*)h);
    if (v) shadow_release(SHADOW_RWLOCK, (uintptr_t)r, h);
    return LE(v);
  }
  return LE(pthread_rwlock_rdlock(r));
}
static int s_pthread_rwlock_wrlock(pthread_rwlock_t* r) {
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, (uintptr_t)r, (const void*)r);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int v = pthread_rwlock_wrlock((pthread_rwlock_t*)h);
    if (v) shadow_release(SHADOW_RWLOCK, (uintptr_t)r, h);
    return LE(v);
  }
  return LE(pthread_rwlock_wrlock(r));
}
static int s_pthread_rwlock_tryrdlock(pthread_rwlock_t* r) {
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, (uintptr_t)r, (const void*)r);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int v = pthread_rwlock_tryrdlock((pthread_rwlock_t*)h);
    if (v) shadow_release(SHADOW_RWLOCK, (uintptr_t)r, h);
    return LE(v);
  }
  return LE(pthread_rwlock_tryrdlock(r));
}
static int s_pthread_rwlock_trywrlock(pthread_rwlock_t* r) {
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, (uintptr_t)r, (const void*)r);
    if (!h) return LE(errno ? errno : ENOMEM);
    const int v = pthread_rwlock_trywrlock((pthread_rwlock_t*)h);
    if (v) shadow_release(SHADOW_RWLOCK, (uintptr_t)r, h);
    return LE(v);
  }
  return LE(pthread_rwlock_trywrlock(r));
}
static int s_pthread_rwlock_unlock(pthread_rwlock_t* r) {
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get(SHADOW_RWLOCK, (uintptr_t)r);
    if (!h) return LE(EPERM);
    const int v = pthread_rwlock_unlock((pthread_rwlock_t*)h);
    shadow_release(SHADOW_RWLOCK, (uintptr_t)r, h);
    if (!v) shadow_release(SHADOW_RWLOCK, (uintptr_t)r, h);
    return LE(v);
  }
  return LE(pthread_rwlock_unlock(r));
}
static int s_pthread_rwlock_destroy(pthread_rwlock_t* r) {
  if (slx_shadow_sync_enabled) {
    const int v = shadow_destroy(SHADOW_RWLOCK, (uintptr_t)r);
    return v == ENOENT ? 0 : LE(v);
  }
  return LE(pthread_rwlock_destroy(r));
}
static int s_pthread_join(pthread_t t, void** r) { return LE(pthread_join(t, r)); }
static int s_pthread_detach(pthread_t t) { return LE(pthread_detach(t)); }

static int s_pthread_rwlock_init(pthread_rwlock_t* rw, const void* attr) {
  (void)attr;
  if (slx_shadow_sync_enabled) {
    void* h = shadow_get_or_insert(SHADOW_RWLOCK, (uintptr_t)rw, (const void*)rw);
    if (!h) return LE(errno ? errno : ENOMEM);
    shadow_release(SHADOW_RWLOCK, (uintptr_t)rw, h); /* creation ref: slot stays LIVE */
    return 0;
  }
  return pthread_rwlock_init(rw, 0);
}

/* pthread_once: Linux pthread_once_t is a 4-byte int (0 = not run). */
static int s_pthread_once(int* once, void* fn) {
  int st = __atomic_load_n(once, __ATOMIC_ACQUIRE);
  if (st == 2) return 0;
  int zero = 0;
  if (__atomic_compare_exchange_n(once, &zero, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    slx_call_guest(fn, slx_cur(), 0, 0, 0, 0);
    __atomic_store_n(once, 2, __ATOMIC_RELEASE);
    return 0;
  }
  while (__atomic_load_n(once, __ATOMIC_ACQUIRE) != 2) sched_yield();
  return 0;
}

/* Keys: guest destructors run when a guest thread ends (from our thread wrapper). */
#define MAX_KEYS 512
static pthread_mutex_t g_key_mx = PTHREAD_MUTEX_INITIALIZER;
static void* g_key_dtor[MAX_KEYS];
static int s_pthread_key_create(pthread_key_t* k, void* dtor) {
  int over = 0;
  pthread_mutex_lock(&g_key_mx);
  const int r = pthread_key_create(k, 0);
  if (!r) {
    if (*k < MAX_KEYS) g_key_dtor[*k] = dtor;
    else over = 1;
  }
  pthread_mutex_unlock(&g_key_mx);
  if (over) slx_log("pthread_key_create: key %d >= MAX_KEYS %d; destructor lost", (int)*k, MAX_KEYS);
  return r;
}
static int s_pthread_key_delete(pthread_key_t k) {
  pthread_mutex_lock(&g_key_mx);
  if (k < MAX_KEYS) g_key_dtor[k] = 0;
  const int r = pthread_key_delete(k);
  pthread_mutex_unlock(&g_key_mx);
  return r;
}

typedef struct tls_dtor { void* fn; void* obj; struct tls_dtor* next; } tls_dtor;
static __thread tls_dtor* t_dtors;
static int s___cxa_thread_atexit_impl(void* fn, void* obj, void* dso) {
  (void)dso;
  tls_dtor* d = malloc(sizeof *d);
  if (!d) { errno = ENOMEM; return -1; }
  d->fn = fn, d->obj = obj, d->next = t_dtors;
  t_dtors = d;
  return 0;
}
static void run_thread_dtors(slx_tcb* t) {
  while (t_dtors) {
    tls_dtor* d = t_dtors;
    t_dtors = d->next;
    slx_call_guest(d->fn, t, (uint64_t)(uintptr_t)d->obj, 0, 0, 0);
    free(d);
  }
  for (int round = 0; round < 4; ++round) {
    int any = 0;
    for (int k = 0; k < MAX_KEYS; ++k) {
      pthread_mutex_lock(&g_key_mx);
      void* dtor = g_key_dtor[k];
      void* v = 0;
      if (dtor) {
        v = pthread_getspecific((pthread_key_t)k);
        if (v) pthread_setspecific((pthread_key_t)k, 0);
      }
      pthread_mutex_unlock(&g_key_mx);
      if (!dtor || !v) continue;
      /* Unlocked first: guest destructors may create or delete keys. */
      slx_call_guest(dtor, t, (uint64_t)(uintptr_t)v, 0, 0, 0);
      any = 1;
    }
    if (!any) break;
  }
}
/* For the built-in mainloop thread (fakepulse): run its guest TLS destructors on the way
 * out, as thread_main does for guest threads. */
void slx_run_thread_dtors(void) {
  slx_tcb* t = slx_cur();
  if (t) run_thread_dtors(t);
}

#define THREAD_ALTSTACK_FALLBACK_GUARD 16384u
#define THREAD_ALTSTACK_MIN_SIZE 65536u
typedef struct {
  void* fn;
  void* arg;
  pthread_mutex_t ready_mx;
  pthread_cond_t ready_cv;
  int ready;
  int start_err;
} thread_start;
static void* thread_main(void* p) {
  thread_start* sp = (thread_start*)p;
  void* fn = sp->fn;
  void* arg = sp->arg;
  slx_tcb* t = slx_new_tcb();
  const int start_err = t ? 0 : EAGAIN;
  pthread_mutex_lock(&sp->ready_mx);
  sp->start_err = start_err;
  sp->ready = 1;
  pthread_cond_signal(&sp->ready_cv);
  pthread_mutex_unlock(&sp->ready_mx);
  if (!t) {
    slx_log("pthread: no guest TCB available; dropping thread start %p", fn);
    return 0;
  }
  const long ps = sysconf(_SC_PAGESIZE);
  const size_t guard = (ps > 0) ? (size_t)ps : (size_t)THREAD_ALTSTACK_FALLBACK_GUARD;
  const size_t min_stk = ((size_t)SIGSTKSZ > (size_t)THREAD_ALTSTACK_MIN_SIZE)
                             ? (size_t)SIGSTKSZ : (size_t)THREAD_ALTSTACK_MIN_SIZE;
  const size_t stk_sz = (min_stk + guard - 1u) & ~(guard - 1u);
  uint8_t* alt_base = 0;
  void* alt_sp = 0;
  const size_t alt_len = guard + stk_sz;
  void* m = mmap(0, alt_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (m != MAP_FAILED) {
    uint8_t* base = (uint8_t*)m;
    if (mprotect(base, guard, PROT_NONE) == 0) {
      stack_t ss;
      memset(&ss, 0, sizeof ss);
      ss.ss_sp = base + guard;
      ss.ss_size = stk_sz;
      ss.ss_flags = 0;
      if (sigaltstack(&ss, 0) == 0) {
        alt_base = base;
        alt_sp = ss.ss_sp;
      } else {
        slx_log("pthread: sigaltstack failed: errno %d", errno);
        munmap(base, alt_len);
      }
    } else {
      slx_log("pthread: mprotect altstack guard failed: errno %d", errno);
      munmap(base, alt_len);
    }
  } else {
    slx_log("pthread: mmap altstack failed: errno %d", errno);
  }
  void* r = (void*)(uintptr_t)slx_call_guest(fn, t, (uint64_t)(uintptr_t)arg, 0, 0, 0);
  run_thread_dtors(t);
  if (alt_base) {
    stack_t cur;
    int inactive = 0;
    if (sigaltstack(0, &cur) == 0) {
      if (cur.ss_sp != alt_sp) {
        inactive = 1; /* guest replaced or disabled our stack */
      } else if (cur.ss_flags & SS_DISABLE) {
        inactive = 1; /* already disabled: ours is inactive */
      } else {
        stack_t off;
        memset(&off, 0, sizeof off);
        off.ss_flags = SS_DISABLE;
        if (sigaltstack(&off, 0) == 0) inactive = 1;
      }
    }
    if (inactive) munmap(alt_base, alt_len);
  }
  slx_free_tcb(t);
  return r;
}
static int s_pthread_create(pthread_t* th, const void* attr, void* fn, void* arg) {
  (void)attr; /* Soloist never builds a pthread_attr_t (no pthread_attr_* imports) */
  thread_start* s = malloc(sizeof *s);
  if (!s) return ENOMEM;
  s->fn = fn;
  s->arg = arg;
  s->ready = 0;
  s->start_err = 0;
  int r = pthread_mutex_init(&s->ready_mx, 0);
  if (r) { free(s); return LE(r); }
  r = pthread_cond_init(&s->ready_cv, 0);
  if (r) {
    pthread_mutex_destroy(&s->ready_mx);
    free(s);
    return LE(r);
  }
  pthread_attr_t a;
  pthread_attr_init(&a);
  pthread_attr_setstacksize(&a, 8u << 20); /* glibc default */
  r = pthread_create(th, &a, thread_main, s);
  pthread_attr_destroy(&a);
  if (r) {
    pthread_cond_destroy(&s->ready_cv);
    pthread_mutex_destroy(&s->ready_mx);
    free(s);
    return LE(r);
  }
  pthread_mutex_lock(&s->ready_mx);
  while (!s->ready) pthread_cond_wait(&s->ready_cv, &s->ready_mx);
  const int start_err = s->start_err;
  pthread_mutex_unlock(&s->ready_mx);
  if (start_err) {
    /* Not detached: the caller has not received the id yet. */
    (void)pthread_join(*th, 0);
    pthread_cond_destroy(&s->ready_cv);
    pthread_mutex_destroy(&s->ready_mx);
    free(s);
    return LE(start_err);
  }
  pthread_cond_destroy(&s->ready_cv);
  pthread_mutex_destroy(&s->ready_mx);
  free(s);
  return 0;
}
static int s_pthread_getschedparam(pthread_t th, int* policy, struct sched_param* sp) {
  const int r = pthread_getschedparam(th, policy, sp);
  if (!r) *policy = *policy == SCHED_FIFO ? 1 : *policy == SCHED_RR ? 2 : 0;
  return r;
}
static int s___register_atfork(void* a, void* b, void* c, void* d) { (void)a, (void)b, (void)c, (void)d; return 0; }

/* semaphores: Linux sem_t is 32 bytes; the host's is 16 */
static int s_sem_init(sem_t* s, int pshared, unsigned v) { (void)pshared; return sem_init(s, 0, v); }

/* ------------------------------------------------------------------ ctype (glibc tables) */
static uint16_t g_ctype_b[384];
static int32_t g_ctype_lower[384], g_ctype_upper[384];
static const uint16_t* g_ctype_b_ptr = g_ctype_b + 128;
static const int32_t* g_ctype_lower_ptr = g_ctype_lower + 128;
static const int32_t* g_ctype_upper_ptr = g_ctype_upper + 128;
static void init_ctype(void) {
  for (int c = -128; c < 256; ++c) {
    uint16_t f = 0;
    const int u = c & 0xff, in = c >= 0 && c < 128;
    if (in && u >= 'A' && u <= 'Z') f |= 0x100 | 0x400 | 0x8 | 0x4000 | 0x8000;
    if (in && u >= 'a' && u <= 'z') f |= 0x200 | 0x400 | 0x8 | 0x4000 | 0x8000;
    if (in && u >= '0' && u <= '9') f |= 0x800 | 0x1000 | 0x8 | 0x4000 | 0x8000;
    if (in && ((u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F'))) f |= 0x1000;
    if (in && (u == ' ' || (u >= 9 && u <= 13))) f |= 0x2000;
    if (in && (u == ' ' || u == '\t')) f |= 0x1;
    if (in && (u < 32 || u == 127)) f |= 0x2;
    if (in && u > 32 && u < 127 && !(f & 0x8)) f |= 0x4 | 0x4000 | 0x8000;
    if (in && u == ' ') f |= 0x4000;
    g_ctype_b[c + 128] = f;
    g_ctype_lower[c + 128] = in && u >= 'A' && u <= 'Z' ? u + 32 : c;
    g_ctype_upper[c + 128] = in && u >= 'a' && u <= 'z' ? u - 32 : c;
  }
}
static const uint16_t** s___ctype_b_loc(void) { return &g_ctype_b_ptr; }
static const int32_t** s___ctype_tolower_loc(void) { return &g_ctype_lower_ptr; }
static const int32_t** s___ctype_toupper_loc(void) { return &g_ctype_upper_ptr; }
static size_t s___ctype_get_mb_cur_max(void) { return MB_CUR_MAX; }

/* ------------------------------------------------------------------ libatomic (lock-based) */
static pthread_mutex_t g_atomic_mx = PTHREAD_MUTEX_INITIALIZER;
static void s___atomic_load(size_t n, const void* src, void* dst, int mo) {
  (void)mo;
  pthread_mutex_lock(&g_atomic_mx);
  memcpy(dst, src, n);
  pthread_mutex_unlock(&g_atomic_mx);
}
static void s___atomic_store(size_t n, void* dst, const void* src, int mo) {
  (void)mo;
  pthread_mutex_lock(&g_atomic_mx);
  memcpy(dst, src, n);
  pthread_mutex_unlock(&g_atomic_mx);
}
static void s___atomic_exchange(size_t n, void* p, const void* val, void* ret, int mo) {
  (void)mo;
  pthread_mutex_lock(&g_atomic_mx);
  memcpy(ret, p, n);
  memcpy(p, val, n);
  pthread_mutex_unlock(&g_atomic_mx);
}
static unsigned __int128 s___atomic_load_16(const unsigned __int128* p, int mo) {
  unsigned __int128 v;
  s___atomic_load(16, p, &v, mo);
  return v;
}
static void s___atomic_store_16(unsigned __int128* p, unsigned __int128 v, int mo) { s___atomic_store(16, p, &v, mo); }

/* ------------------------------------------------------------------ stdio + fortify */
static void* s___memcpy_chk(void* d, const void* s, size_t n, size_t dl) { (void)dl; return memcpy(d, s, n); }
static void* s___memset_chk(void* d, int c, size_t n, size_t dl) { (void)dl; return memset(d, c, n); }
static void s___explicit_bzero_chk(void* d, size_t n, size_t dl) { (void)dl; explicit_bzero(d, n); }
static long s___fdelt_chk(long d) { return d / 64; }
static char* s___fgets_chk(char* b, size_t sz, int n, FILE* f) { (void)sz; return fgets(b, n, f); }
static int s___vsnprintf_chk(char* s, size_t n, int fl, size_t sl, const char* fmt, va_list ap) {
  (void)fl, (void)sl;
  return vsnprintf(s, n, fmt, ap);
}
static int s___vfprintf_chk(FILE* f, int fl, const char* fmt, va_list ap) { (void)fl; return vfprintf(f, fmt, ap); }
static int s___sprintf_chk(char* s, int fl, size_t sl, const char* fmt, ...) {
  (void)fl, (void)sl;
  va_list ap;
  va_start(ap, fmt);
  const int r = vsprintf(s, fmt, ap);
  va_end(ap);
  return r;
}
static int s___fprintf_chk(FILE* f, int fl, const char* fmt, ...) {
  (void)fl;
  va_list ap;
  va_start(ap, fmt);
  const int r = vfprintf(f, fmt, ap);
  va_end(ap);
  return r;
}
static int s___isoc99_vsscanf(const char* s, const char* fmt, va_list ap) { return vsscanf(s, fmt, ap); }
static int s___isoc99_sscanf(const char* s, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int r = vsscanf(s, fmt, ap);
  va_end(ap);
  return r;
}
static int s___isoc23_fscanf(FILE* f, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int r = vfscanf(f, fmt, ap);
  va_end(ap);
  return r;
}
static int s___isoc23_sscanf(const char* s, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int r = vsscanf(s, fmt, ap);
  va_end(ap);
  return r;
}
static long s___isoc23_strtol(const char* s, char** e, int b) { return strtol(s, e, b); }
static long long s___isoc23_strtoll(const char* s, char** e, int b) { return strtoll(s, e, b); }
static unsigned long s___isoc23_strtoul(const char* s, char** e, int b) { return strtoul(s, e, b); }
static unsigned long long s___isoc23_strtoull(const char* s, char** e, int b) { return strtoull(s, e, b); }
static void s___assert_fail(const char* a, const char* file, unsigned line, const char* fn) {
  trace_session_crash(SIGABRT, 0, 0);
  slx_log("guest assertion failed: %s (%s:%u %s)", a, file, line, fn);
  _exit(134);
}
static char* s_strerror(int e) { return strerror(slx_errno_to_host(e)); }
static char* s_strerror_r(int e, char* buf, size_t n) { /* GNU variant: returns the string */
  strerror_r(slx_errno_to_host(e), buf, n);
  return buf;
}
static int s___xpg_strerror_r(int e, char* buf, size_t n) {
#if defined(__GLIBC__) && defined(_GNU_SOURCE)
  /* glibc _GNU_SOURCE strerror_r returns char*, not int; copy manually. */
  const char* s = strerror_r(slx_errno_to_host(e), buf, n);
  if (s != buf && n) { size_t k = strnlen(s, n - 1); memcpy(buf, s, k); buf[k] = 0; }
  return 0;
#else
  return strerror_r(slx_errno_to_host(e), buf, n);
#endif
}

/* qsort: the comparator is guest code */
static void* g_qs_cmp;
static slx_tcb* g_qs_t;
static void msort(uint8_t* b, size_t n, size_t sz, uint8_t* tmp, void* cmp, slx_tcb* t) {
  if (n < 2) return;
  const size_t h = n / 2;
  msort(b, h, sz, tmp, cmp, t);
  msort(b + h * sz, n - h, sz, tmp, cmp, t);
  size_t i = 0, j = h, k = 0;
  while (i < h && j < n) {
    const int c = (int)slx_call_guest(cmp, t, (uint64_t)(uintptr_t)(b + i * sz), (uint64_t)(uintptr_t)(b + j * sz), 0, 0);
    if (c <= 0) memcpy(tmp + k++ * sz, b + i++ * sz, sz);
    else memcpy(tmp + k++ * sz, b + j++ * sz, sz);
  }
  while (i < h) memcpy(tmp + k++ * sz, b + i++ * sz, sz);
  while (j < n) memcpy(tmp + k++ * sz, b + j++ * sz, sz);
  memcpy(b, tmp, n * sz);
}
static void s_qsort(void* base, size_t n, size_t sz, void* cmp) {
  if (n < 2 || !sz) return;
  uint8_t* tmp = malloc(n * sz);
  msort(base, n, sz, tmp, cmp, slx_cur());
  free(tmp);
  (void)g_qs_cmp, (void)g_qs_t;
}

static char* s_secure_getenv(const char* n) { return getenv(n); }

/* ------------------------------------------------------------------ locales */
/* Linux categories: CTYPE 0, NUMERIC 1, TIME 2, COLLATE 3, MONETARY 4, MESSAGES 5, ALL 6 */
static const int k_lc[] = {LC_CTYPE, LC_NUMERIC, LC_TIME, LC_COLLATE, LC_MONETARY, LC_MESSAGES, LC_ALL};
static const int k_lc_mask[] = {LC_CTYPE_MASK, LC_NUMERIC_MASK, LC_TIME_MASK, LC_COLLATE_MASK,
                                LC_MONETARY_MASK, LC_MESSAGES_MASK};
static char* s_setlocale(int cat, const char* name) {
  if (cat < 0 || cat > 6) { errno = EINVAL; return 0; }
  return setlocale(k_lc[cat], name);
}
/* glibc's struct __locale_struct: compiled C++ (libc++) reads __ctype_b & co
 * straight out of it, so hand out this layout with the host locale_t inside. */
typedef struct glocale {
  void* locales[13];
  const uint16_t* ctype_b;
  const int32_t* ctype_tolower;
  const int32_t* ctype_toupper;
  const char* names[13];
  locale_t host;
} glocale;
#define GLOBAL_LOCALE ((glocale*)-1)
static locale_t H(glocale* g) { return g == GLOBAL_LOCALE || !g ? LC_GLOBAL_LOCALE : g->host; }
static glocale* s_newlocale(int mask, const char* name, glocale* base) {
  int h = 0;
  for (int c = 0; c < 6; ++c)
    if (mask & (1 << c)) h |= k_lc_mask[c];
  locale_t hb = base && base != GLOBAL_LOCALE ? base->host : 0;
  locale_t r = newlocale(h, name, hb);
  if (!r && name && strchr(name, '.')) r = newlocale(h, "C.UTF-8", hb); /* locale not installed */
  if (!r) r = newlocale(h, "C", hb);
  if (!r) return 0;
  glocale* g = base && base != GLOBAL_LOCALE ? base : calloc(1, sizeof *g);
  g->host = r;
  g->ctype_b = g_ctype_b_ptr, g->ctype_tolower = g_ctype_lower_ptr, g->ctype_toupper = g_ctype_upper_ptr;
  for (int i = 0; i < 13; ++i) g->names[i] = "C";
  return g;
}
static __thread glocale* t_glocale = GLOBAL_LOCALE;
static glocale* s_uselocale(glocale* g) {
  glocale* prev = t_glocale;
  if (g) {
    uselocale(H(g));
    t_glocale = g;
  }
  return prev;
}
static void s_freelocale(glocale* g) {
  if (!g || g == GLOBAL_LOCALE) return;
  freelocale(g->host);
  free(g);
}
static double s_strtod_l(const char* a, char** e, glocale* l) { return strtod_l(a, e, H(l)); }
static float s_strtof_l(const char* a, char** e, glocale* l) { return strtof_l(a, e, H(l)); }
static long double s_strtold_l(const char* a, char** e, glocale* l) { return strtold_l(a, e, H(l)); }
static long long s_strtoll_l(const char* a, char** e, int b, glocale* l) { return strtoll_l(a, e, b, H(l)); }
static unsigned long long s_strtoull_l(const char* a, char** e, int b, glocale* l) { return strtoull_l(a, e, b, H(l)); }
static int s_strcoll_l(const char* a, const char* b, glocale* l) { return strcoll_l(a, b, H(l)); }
static size_t s_strxfrm_l(char* d, const char* s, size_t n, glocale* l) { return strxfrm_l(d, s, n, H(l)); }
static int s_wcscoll_l(const wchar_t* a, const wchar_t* b, glocale* l) { return wcscoll_l(a, b, H(l)); }
static size_t s_wcsxfrm_l(wchar_t* d, const wchar_t* s, size_t n, glocale* l) { return wcsxfrm_l(d, s, n, H(l)); }
static size_t s_strftime_l(char* s, size_t n, const char* f, const struct tm* t, glocale* l) { return strftime_l(s, n, f, t, H(l)); }
static int s_tolower_l(int c, glocale* l) { return tolower_l(c, H(l)); }
static int s_toupper_l(int c, glocale* l) { return toupper_l(c, H(l)); }
static wint_t s_towlower_l(wint_t c, glocale* l) { return towlower_l(c, H(l)); }
static wint_t s_towupper_l(wint_t c, glocale* l) { return towupper_l(c, H(l)); }
#define ISW(n) static int s_isw##n##_l(wint_t c, glocale* l) { return isw##n##_l(c, H(l)); }
ISW(alpha) ISW(blank) ISW(cntrl) ISW(digit) ISW(lower) ISW(print) ISW(punct) ISW(space) ISW(upper) ISW(xdigit)

/* ------------------------------------------------------------------ multibyte */
/* glibc mbstate_t is 8 bytes, the host's 128: keep conversion state on the host
 * side (fresh per call; fine for complete UTF-8 sequences, which is all Soloist feeds). */
static size_t s_mbrtowc(wchar_t* pwc, const char* s, size_t n, void* ps) {
  (void)ps;
  mbstate_t st;
  memset(&st, 0, sizeof st);
  return mbrtowc(pwc, s, n, &st);
}
static size_t s_wcrtomb(char* s, wchar_t wc, void* ps) {
  (void)ps;
  mbstate_t st;
  memset(&st, 0, sizeof st);
  return wcrtomb(s, wc, &st);
}
static size_t s_mbsrtowcs(wchar_t* d, const char** s, size_t n, void* ps) {
  (void)ps;
  mbstate_t st;
  memset(&st, 0, sizeof st);
  return mbsrtowcs(d, s, n, &st);
}
static size_t s_mbsnrtowcs(wchar_t* d, const char** s, size_t nms, size_t n, void* ps) {
  (void)ps;
  mbstate_t st;
  memset(&st, 0, sizeof st);
  return mbsnrtowcs(d, s, nms, n, &st);
}
static size_t s_wcsnrtombs(char* d, const wchar_t** s, size_t nwc, size_t n, void* ps) {
  (void)ps;
  mbstate_t st;
  memset(&st, 0, sizeof st);
  return wcsnrtombs(d, s, nwc, n, &st);
}

/* ------------------------------------------------------------------ system info */
struct linux_utsname { char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65]; };
static int s_uname(struct linux_utsname* u) {
  struct utsname h;
  if (uname(&h)) return -1;
  memset(u, 0, sizeof *u);
  /* Linux software checks for Linux; say what the ABI is, with the host in version */
  snprintf(u->sysname, 65, "Linux");
  snprintf(u->nodename, 65, "%s", h.nodename);
  snprintf(u->release, 65, "6.1.0");
  snprintf(u->version, 65, "slx on %.24s %.30s", h.sysname, h.release);
  snprintf(u->machine, 65, "x86_64");
  return 0;
}
static int lim_to_host(int r) {
  switch (r) {
    case 0: return RLIMIT_CPU; case 1: return RLIMIT_FSIZE; case 2: return RLIMIT_DATA;
    case 3: return RLIMIT_STACK; case 4: return RLIMIT_CORE; case 5: return RLIMIT_RSS;
    case 6: return RLIMIT_NPROC; case 7: return RLIMIT_NOFILE; case 8: return RLIMIT_MEMLOCK;
    case 9: return RLIMIT_AS; default: return -1;
  }
}
static int s_getrlimit(int r, struct rlimit* rl) {
  const int h = lim_to_host(r);
  if (h < 0) { rl->rlim_cur = rl->rlim_max = RLIM_INFINITY; return 0; }
  return getrlimit(h, rl);
}
struct linux_passwd { char* pw_name; char* pw_passwd; uint32_t pw_uid, pw_gid; char* pw_gecos; char* pw_dir; char* pw_shell; };
static struct linux_passwd* s_getpwuid(uint32_t uid) {
  static struct linux_passwd lp;
  struct passwd* p = getpwuid(uid);
  if (!p) return 0;
  lp.pw_name = p->pw_name, lp.pw_passwd = p->pw_passwd, lp.pw_uid = p->pw_uid, lp.pw_gid = p->pw_gid;
  lp.pw_gecos = p->pw_gecos, lp.pw_dir = p->pw_dir, lp.pw_shell = p->pw_shell;
  return &lp;
}

/* ------------------------------------------------------------------ table */
#define S(name) {#name, (void*)s_##name}
const slx_shim slx_shims_core[] = {
    S(clock_gettime), S(syscall), S(getrandom), S(sysconf),
    S(pthread_mutexattr_init), S(pthread_mutexattr_destroy), S(pthread_mutexattr_settype),
    S(pthread_mutexattr_setpshared), S(pthread_mutexattr_setrobust), S(pthread_mutex_init),
    S(pthread_mutex_consistent), S(pthread_condattr_init), S(pthread_condattr_destroy),
    S(pthread_condattr_setclock), S(pthread_condattr_getclock), S(pthread_cond_init), S(pthread_cond_clockwait), S(pthread_rwlock_init),
    S(pthread_once), S(pthread_key_create), S(pthread_key_delete), S(__cxa_thread_atexit_impl),
    S(pthread_create), S(pthread_getschedparam), S(pthread_cond_timedwait), S(pthread_cond_wait),
    S(pthread_mutex_lock), S(pthread_mutex_trylock), S(pthread_mutex_unlock), S(pthread_mutex_timedlock),
    S(pthread_mutex_destroy), S(pthread_cond_signal), S(pthread_cond_broadcast), S(pthread_cond_destroy),
    S(pthread_rwlock_rdlock),
    S(pthread_rwlock_wrlock), S(pthread_rwlock_unlock), S(pthread_rwlock_tryrdlock),
    S(pthread_rwlock_trywrlock), S(pthread_rwlock_destroy), S(pthread_join), S(pthread_detach), S(__register_atfork), S(sem_init),
    S(__ctype_b_loc), S(__ctype_tolower_loc), S(__ctype_toupper_loc), S(__ctype_get_mb_cur_max),
    S(__atomic_load), S(__atomic_store), S(__atomic_exchange), S(__atomic_load_16), S(__atomic_store_16),
    S(__memcpy_chk), S(__memset_chk), S(__explicit_bzero_chk), S(__fdelt_chk), S(__fgets_chk),
    S(__vsnprintf_chk), S(__vfprintf_chk), S(__sprintf_chk), S(__fprintf_chk), S(__isoc99_vsscanf),
    S(__isoc99_sscanf), S(__isoc23_sscanf), S(__isoc23_fscanf), S(__isoc23_strtol), S(__isoc23_strtoll),
    S(__isoc23_strtoul), S(__isoc23_strtoull), S(__assert_fail), S(strerror), S(strerror_r),
    S(__xpg_strerror_r), S(qsort), S(secure_getenv), S(setlocale), S(newlocale), S(uselocale), S(freelocale),
    S(strtod_l), S(strtof_l), S(strtold_l), S(strtoll_l), S(strtoull_l), S(strcoll_l), S(strxfrm_l), S(wcscoll_l),
    S(wcsxfrm_l), S(strftime_l), S(tolower_l), S(toupper_l), S(towlower_l), S(towupper_l), S(iswalpha_l),
    S(iswblank_l), S(iswcntrl_l), S(iswdigit_l), S(iswlower_l), S(iswprint_l), S(iswpunct_l), S(iswspace_l),
    S(iswupper_l), S(iswxdigit_l), S(mbrtowc),
    S(wcrtomb), S(mbsrtowcs), S(mbsnrtowcs), S(wcsnrtombs), S(uname), S(getrlimit), S(getpwuid),
};
const size_t slx_shims_core_count = sizeof slx_shims_core / sizeof slx_shims_core[0];

__attribute__((constructor)) static void core_init(void) { init_ctype(); }

#ifdef SLX_PS5
/* Not in the PS5 SDK's libc. */
void explicit_bzero(void* p, size_t n) {
  volatile unsigned char* v = p;
  while (n--) *v++ = 0;
}
void* memmem(const void* h, size_t hl, const void* n, size_t nl) {
  if (!nl) return (void*)h;
  for (const unsigned char* p = h; hl >= nl; ++p, --hl)
    if (*p == *(const unsigned char*)n && !memcmp(p, n, nl)) return (void*)p;
  return 0;
}
#endif

#ifdef SLX_PS5
/* Missing from the PS5 SDK libc. Soloist only uses the C/UTF-8 locales, so the
 * locale argument changes nothing. */
long gethostid(void) { return 0; }

/* strptime: the subset used for HTTP and ISO 8601 dates. */
static const char* const k_mon[] = {"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"};
static const char* const k_day[] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};
static const char* num(const char* s, int lo, int hi, int maxd, int* out) {
  int v = 0, d = 0;
  while (*s == ' ' && maxd > 1) ++s;
  if (*s == '+' || *s == '-') return 0;
  while (d < maxd && *s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0'), ++d;
  if (!d || v < lo || v > hi) return 0;
  *out = v;
  return s;
}
static const char* name(const char* s, const char* const* tab, int n, int* out) {
  for (int i = 0; i < n; ++i)
    if (!strncasecmp(s, tab[i], 3)) {
      *out = i;
      s += 3;
      while (isalpha((unsigned char)*s)) ++s; /* full names */
      return s;
    }
  return 0;
}
char* strptime(const char* s, const char* f, struct tm* tm) {
  int v;
  for (; *f && s; ++f) {
    if (isspace((unsigned char)*f)) { while (isspace((unsigned char)*s)) ++s; continue; }
    if (*f != '%') { if (*s++ != *f) return 0; continue; }
    switch (*++f) {
      case 'Y': if ((s = num(s, 0, 9999, 4, &v))) tm->tm_year = v - 1900; break;
      case 'y': if ((s = num(s, 0, 99, 2, &v))) tm->tm_year = v < 69 ? v + 100 : v; break;
      case 'm': if ((s = num(s, 1, 12, 2, &v))) tm->tm_mon = v - 1; break;
      case 'd': case 'e': if ((s = num(s, 1, 31, 2, &v))) tm->tm_mday = v; break;
      case 'H': if ((s = num(s, 0, 23, 2, &v))) tm->tm_hour = v; break;
      case 'M': if ((s = num(s, 0, 59, 2, &v))) tm->tm_min = v; break;
      case 'S': if ((s = num(s, 0, 61, 2, &v))) tm->tm_sec = v; break;
      case 'j': if ((s = num(s, 1, 366, 3, &v))) tm->tm_yday = v - 1; break;
      case 'b': case 'B': case 'h': if ((s = name(s, k_mon, 12, &v))) tm->tm_mon = v; break;
      case 'a': case 'A': if ((s = name(s, k_day, 7, &v))) tm->tm_wday = v; break;
      case 'T': s = strptime(s, "%H:%M:%S", tm); break;
      case 'D': s = strptime(s, "%m/%d/%y", tm); break;
      case 'R': s = strptime(s, "%H:%M", tm); break;
      case 'F': s = strptime(s, "%Y-%m-%d", tm); break;
      case 'Z': while (isalpha((unsigned char)*s)) ++s; break;
      case 'z':
        if (*s == 'Z') { ++s; break; }
        if (*s == '+' || *s == '-') {
          const int sg = *s++ == '-' ? -1 : 1;
          int hh = 0, mm = 0;
          if (!(s = num(s, 0, 23, 2, &hh))) break;
          if (*s == ':') ++s;
          if (*s >= '0' && *s <= '9') s = num(s, 0, 59, 2, &mm);
          tm->tm_gmtoff = sg * (hh * 3600 + mm * 60);
        } else {
          s = 0;
        }
        break;
      case 'n': case 't': while (isspace((unsigned char)*s)) ++s; break;
      case '%': if (*s++ != '%') return 0; break;
      default: return 0;
    }
  }
  return (char*)s;
}
#endif
