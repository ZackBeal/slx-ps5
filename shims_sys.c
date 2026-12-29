// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* slx batch 2: files, sockets, epoll/eventfd/timerfd, signals, dl*, process. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pthread_np.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/filio.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "shims.h"
#include "slx.h"

#define UNSUPPORTED(name, err)          \
  do {                                  \
    slx_log("%s: not supported", name); \
    errno = err;                        \
    return -1;                          \
  } while (0)

/* Virtual descriptor table (eventfd, timerfd, epoll): used by fcntl/ioctl below. */
enum { K_NONE, K_EVENT, K_TIMER, K_EPOLL };
typedef struct { uint8_t kind; uint8_t sem, nonblock; uint32_t gen; int wfd; uint64_t count; } fdinfo;
#define MAXFD 65536
static fdinfo g_fd[MAXFD];
static pthread_mutex_t g_fdmx = PTHREAD_MUTEX_INITIALIZER;

/* ================================================================== files */
/* Linux-only paths the guest expects: answer them ourselves. */
static const char* ca_bundle(void) {
  static char path[1024];
  if (!path[0]) {
    const char* e = getenv("SLX_CA_BUNDLE");
    if (e) snprintf(path, sizeof path, "%s", e);
    else snprintf(path, sizeof path, "%s/ca-bundle.pem", slx_self_dir());
  }
  return path;
}
/* Linux exposes the machine's identity in /sys/.../dmi/id; give the guest this
 * machine's real values (FreeBSD: SMBIOS via kenv; PS5: Sony / PlayStation 5). */
#ifndef SLX_PS5
#include <kenv.h>
#endif
static const char* dmi_file(const char* leaf) {
  static char dir[1100];
  static int made;
  if (!made) {
    made = 1;
    snprintf(dir, sizeof dir, "%s/sysfs", slx_self_dir());
    mkdir(dir, 0700);
    const char* keys[][2] = {{"sys_vendor", "smbios.system.maker"}, {"product_name", "smbios.system.product"}};
    for (int i = 0; i < 2; ++i) {
      char val[256] = "";
#ifdef SLX_PS5
      snprintf(val, sizeof val, "%s", i == 0 ? "Sony Interactive Entertainment" : "PlayStation 5");
#else
      if (kenv(KENV_GET, keys[i][1], val, sizeof val) <= 0) snprintf(val, sizeof val, "unknown");
#endif
      char f[1200];
      snprintf(f, sizeof f, "%s/%s", dir, keys[i][0]);
      FILE* o = fopen(f, "w");
      if (o) fprintf(o, "%s\n", val), fclose(o);
      if (slx_verbose) slx_log("dmi %s = %s", keys[i][0], val);
    }
  }
  static __thread char out[1200];
  snprintf(out, sizeof out, "%s/%s", dir, leaf);
  return out;
}
static const char* fix_path(const char* p) {
  if (!p) return p;
  if (!strncmp(p, "/sys/devices/virtual/dmi/id/", 28) || !strncmp(p, "/sys/class/dmi/id/", 18))
    return dmi_file(strrchr(p, '/') + 1);
  if (slx_streq(p, "/proc/self/exe")) return g_img.path;
  if (slx_streq(p, "/etc/ssl/certs/ca-certificates.crt")) return ca_bundle(); /* first path Soloist tries */
  if (!strncmp(p, "/proc/", 6) && slx_verbose) slx_log("guest path %s (no /proc here)", p);
  return p;
}
static ssize_t s_readlink(const char* p, char* buf, size_t n) {
  if (p && slx_streq(p, "/proc/self/exe")) {
    char full[1024];
    const char* src = realpath(g_img.path, full) ? full : g_img.path;
    size_t l = strlen(src);
    if (l > n) l = n;
    memcpy(buf, src, l);
    return (ssize_t)l;
  }
  return readlink(p, buf, n);
}
static char* s_realpath(const char* p, char* out) { return realpath(fix_path(p), out); }
static int provider_cb(void* prov, void* arg) {
  (void)arg;
  void* gn = slx_guest_sym("OSSL_PROVIDER_get0_name");
  const char* n = gn ? (const char*)(uintptr_t)slx_call_guest(gn, slx_cur(), (uint64_t)(uintptr_t)prov, 0, 0, 0) : "?";
  slx_log("  loaded provider: %s", n);
  return 1;
}
/* SLX_SSLDEBUG: when the guest logs an Es256OpenSsl error, print OpenSSL's error
 * queue for that thread (read through the guest's own exported ERR_* functions). */
static size_t s_fwrite(const void* p, size_t sz, size_t n, FILE* f) {
  static int dbg = -1;
  if (dbg < 0) dbg = getenv("SLX_SSLDEBUG") != NULL;
  if (dbg && sz * n < 4096 && memmem(p, sz * n, "Es256OpenSsl", 12)) {
    void* get = slx_guest_sym("ERR_get_error_all");
    void* str = slx_guest_sym("ERR_error_string_n");
    char* buf = get ? malloc(256) : 0;
    for (int i = 0; buf && i < 16; ++i) {
      const char *file = 0, *func = 0, *data = 0;
      int line = 0, flags = 0;
      const unsigned long e = (unsigned long)slx_call_guest5(get, slx_cur(), (uint64_t)(uintptr_t)&file,
          (uint64_t)(uintptr_t)&line, (uint64_t)(uintptr_t)&func, (uint64_t)(uintptr_t)&data, (uint64_t)(uintptr_t)&flags);
      if (!e) break;
      slx_call_guest(str, slx_cur(), e, (uint64_t)(uintptr_t)buf, 256, 0);
      slx_log("openssl error: %s at %s:%d %s: %s", buf, file ? file : "?", line, func ? func : "?",
              data && (flags & 2) ? data : "");
    }
    free(buf);
    void* avail = slx_guest_sym("OSSL_PROVIDER_available");
    void* load = slx_guest_sym("OSSL_PROVIDER_load");
    if (avail && load) {
      static const char* names[] = {"default", "base", "fips", "legacy"};
      for (int i = 0; i < 4; ++i)
        slx_log("openssl provider %s available: %d", names[i],
                (int)slx_call_guest(avail, slx_cur(), 0, (uint64_t)(uintptr_t)names[i], 0, 0));
      const uint64_t pr = slx_call_guest(load, slx_cur(), 0, (uint64_t)(uintptr_t)"default", 0, 0);
      slx_log("OSSL_PROVIDER_load(default) -> %p", (void*)(uintptr_t)pr);
      void* km = slx_guest_sym("EVP_KEYMGMT_fetch");
      void* md = slx_guest_sym("EVP_MD_fetch");
      void* ci = slx_guest_sym("EVP_CIPHER_fetch");
      void* sc = slx_guest_sym("OPENSSL_strcasecmp");
      static const char* kn[] = {"EC", "id-ecPublicKey", "RSA", "X25519", "1.2.840.10045.2.1"};
      for (int i = 0; i < 5; ++i)
        slx_log("  EVP_KEYMGMT_fetch(%s) -> %p", kn[i], (void*)(uintptr_t)slx_call_guest(km, slx_cur(), 0, (uint64_t)(uintptr_t)kn[i], 0, 0));
      {
        void* da = slx_guest_sym("OSSL_PROVIDER_do_all");
        static const char* pn[] = {"platform_security", "default"};
        for (int i = 0; i < 2; ++i)
          slx_log("  available(%s) = %d", pn[i], (int)slx_call_guest(avail, slx_cur(), 0, (uint64_t)(uintptr_t)pn[i], 0, 0));
        if (da) {
          void* pcb = slx_stub_for("slx_provider_cb", (void*)provider_cb);
          if (!pcb) { /* stub table exhausted: fail the write, never pass NULL to the guest */
            errno = ENOMEM;
            return 0;
          }
          slx_call_guest(da, slx_cur(), 0, (uint64_t)(uintptr_t)pcb, 0, 0);
        }
        void* gp = slx_guest_sym("EVP_get1_default_properties");
        if (gp) {
          char* props = (char*)(uintptr_t)slx_call_guest(gp, slx_cur(), 0, 0, 0, 0);
          slx_log("  default properties: \"%s\"", props ? props : "(null)");
        }
        void* fe = slx_guest_sym("EVP_default_properties_is_fips_enabled");
        if (fe) slx_log("  fips enabled by default properties: %d", (int)slx_call_guest(fe, slx_cur(), 0, 0, 0, 0));
      }
      {
        void* vmaj = slx_guest_sym("OPENSSL_version_major");
        void* vmin = slx_guest_sym("OPENSSL_version_minor");
        void* vpat = slx_guest_sym("OPENSSL_version_patch");
        slx_log("  OpenSSL %d.%d.%d", (int)slx_call_guest(vmaj, slx_cur(), 0, 0, 0, 0),
                (int)slx_call_guest(vmin, slx_cur(), 0, 0, 0, 0), (int)slx_call_guest(vpat, slx_cur(), 0, 0, 0, 0));
        void* qo = slx_guest_sym("OSSL_PROVIDER_query_operation");
        int nocache = 0;
        const char* const* tab = (const char* const*)(uintptr_t)slx_call_guest(qo, slx_cur(), pr, 1 /* OSSL_OP_DIGEST */,
                                                                                (uint64_t)(uintptr_t)&nocache, 0);
        /* OSSL_ALGORITHM: { names, property_definition, implementation, description } */
        int n = 0;
        for (const char* const* a = tab; a && a[0] && n < 100; a += 4) ++n;
        slx_log("  default provider digest table %p: %d entries, first %s", (void*)tab, n, tab && tab[0] ? tab[0] : "-");
        void* st = slx_guest_sym("OSSL_PROVIDER_self_test");
        if (st) slx_log("  self test: %d", (int)slx_call_guest(st, slx_cur(), pr, 0, 0, 0));
      }
      int trace_started = slx_trace_to("/tmp/fetch.trace") == 0;
      slx_log("  EVP_MD_fetch(SHA256) -> %p", (void*)(uintptr_t)slx_call_guest(md, slx_cur(), 0, (uint64_t)(uintptr_t)"SHA256", 0, 0));
      if (trace_started) slx_trace_to(0);
      char eb2[256];
      void* get2 = slx_guest_sym("ERR_get_error_all");
      for (int i = 0; get2 && i < 8; ++i) {
        const char *file = 0, *func = 0, *data = 0;
        int line = 0, flags = 0;
        const unsigned long e = (unsigned long)slx_call_guest5(get2, slx_cur(), (uint64_t)(uintptr_t)&file,
            (uint64_t)(uintptr_t)&line, (uint64_t)(uintptr_t)&func, (uint64_t)(uintptr_t)&data, (uint64_t)(uintptr_t)&flags);
        if (!e) break;
        slx_call_guest(slx_guest_sym("ERR_error_string_n"), slx_cur(), e, (uint64_t)(uintptr_t)eb2, sizeof eb2, 0);
        slx_log("  fetch error: %s at %s:%d %s: %s", eb2, file ? file : "?", line, func ? func : "?", data && (flags & 2) ? data : "");
      }
      slx_log("  EVP_CIPHER_fetch(AES-128-GCM) -> %p", (void*)(uintptr_t)slx_call_guest(ci, slx_cur(), 0, (uint64_t)(uintptr_t)"AES-128-GCM", 0, 0));
      slx_log("  OPENSSL_strcasecmp(EC, ec) -> %d", (int)slx_call_guest(sc, slx_cur(), (uint64_t)(uintptr_t)"EC", (uint64_t)(uintptr_t)"ec", 0, 0));
      void* get = slx_guest_sym("ERR_get_error_all");
      char eb[256];
      for (int i = 0; get && i < 8; ++i) {
        const char *file = 0, *func = 0, *data = 0;
        int line = 0, flags = 0;
        const unsigned long e = (unsigned long)slx_call_guest5(get, slx_cur(), (uint64_t)(uintptr_t)&file,
            (uint64_t)(uintptr_t)&line, (uint64_t)(uintptr_t)&func, (uint64_t)(uintptr_t)&data, (uint64_t)(uintptr_t)&flags);
        if (!e) break;
        slx_call_guest(slx_guest_sym("ERR_error_string_n"), slx_cur(), e, (uint64_t)(uintptr_t)eb, sizeof eb, 0);
        slx_log("  load error: %s at %s:%d %s: %s", eb, file ? file : "?", line, func ? func : "?", data && (flags & 2) ? data : "");
      }
    }
  }
  return fwrite(p, sz, n, f);
}
static FILE* s_fopen(const char* p, const char* m) { return fopen(fix_path(p), m); }
static int s_access(const char* p, int m) { return access(fix_path(p), m); }
static int oflags_to_host(int f) {
  int h = f & 3; /* O_RDONLY/O_WRONLY/O_RDWR */
  if (f & 0x40) h |= O_CREAT;
  if (f & 0x80) h |= O_EXCL;
  if (f & 0x100) h |= O_NOCTTY;
  if (f & 0x200) h |= O_TRUNC;
  if (f & 0x400) h |= O_APPEND;
  if (f & 0x800) h |= O_NONBLOCK;
  if (f & 0x1000) h |= O_SYNC; /* O_DSYNC */
  if (f & 0x4000) h |= O_DIRECT;
  if (f & 0x10000) h |= O_DIRECTORY;
  if (f & 0x20000) h |= O_NOFOLLOW;
  if (f & 0x80000) h |= O_CLOEXEC;
  return h;
}
static int oflags_to_linux(int h) {
  int f = h & 3;
  if (h & O_APPEND) f |= 0x400;
  if (h & O_NONBLOCK) f |= 0x800;
  if (h & O_SYNC) f |= 0x101000;
  if (h & O_DIRECT) f |= 0x4000;
  return f;
}
static int s_open(const char* p, int f, ...) {
  va_list ap;
  va_start(ap, f);
  const int mode = va_arg(ap, int);
  va_end(ap);
  return open(fix_path(p), oflags_to_host(f), mode);
}
static int s_openat(int dfd, const char* p, int f, ...) {
  va_list ap;
  va_start(ap, f);
  const int mode = va_arg(ap, int);
  va_end(ap);
  return openat(dfd, p, oflags_to_host(f), mode);
}

struct linux_flock { int16_t l_type, l_whence; int64_t l_start, l_len; int32_t l_pid; };
/* Host fcntl for one command. The caller holds g_fdmx whenever fd is in range. */
static int fcntl_host(int fd, int cmd, long arg) {
  switch (cmd) {
    case 0: return fcntl(fd, F_DUPFD, (int)arg);
    case 1: return fcntl(fd, F_GETFD);
    case 2: return fcntl(fd, F_SETFD, (int)arg & 1 ? FD_CLOEXEC : 0);
    case 3: { const int r = fcntl(fd, F_GETFL); return r < 0 ? r : oflags_to_linux(r); }
    case 4: return fcntl(fd, F_SETFL, oflags_to_host((int)arg) & (O_APPEND | O_NONBLOCK | O_DIRECT));
    case 5: case 6: case 7: {
      struct linux_flock* l = (struct linux_flock*)arg;
      if (!l) { errno = EFAULT; return -1; }
      struct flock h;
      memset(&h, 0, sizeof h);
      h.l_type = l->l_type == 0 ? F_RDLCK : l->l_type == 1 ? F_WRLCK : F_UNLCK;
      h.l_whence = l->l_whence, h.l_start = l->l_start, h.l_len = l->l_len;
      const int r = fcntl(fd, cmd == 5 ? F_GETLK : cmd == 6 ? F_SETLK : F_SETLKW, &h);
      if (!r && cmd == 5) {
        l->l_type = h.l_type == F_RDLCK ? 0 : h.l_type == F_WRLCK ? 1 : 2;
        l->l_start = h.l_start, l->l_len = h.l_len, l->l_pid = h.l_pid;
      }
      return r;
    }
    case 1030: return fcntl(fd, F_DUPFD_CLOEXEC, (int)arg);
    default:
      slx_log("fcntl cmd %d not supported", cmd);
      errno = EINVAL;
      return -1;
  }
}
static int s_fcntl(int fd, int cmd, ...) {
  va_list ap;
  va_start(ap, cmd);
  long arg = 0;
  /* only the commands that take an argument may read one */
  if (cmd == 0 || cmd == 2 || (cmd >= 4 && cmd <= 7) || cmd == 1030) arg = va_arg(ap, long);
  va_end(ap);
  /* F_SETLKW (7) can block, so it never holds g_fdmx. Every other command runs its virtual-kind
   * check and its host fcntl() under g_fdmx: a virtual eventfd/timerfd cannot be substituted
   * between the two. */
  if (fd < 0 || fd >= MAXFD || cmd == 7) return fcntl_host(fd, cmd, arg);
  pthread_mutex_lock(&g_fdmx);
  const int kind = g_fd[fd].kind;
  /* Virtual eventfd/timerfd: O_NONBLOCK lives in g_fd (the backing pipe stays O_NONBLOCK).
   * Virtual descriptors cannot be duplicated: an alias would dodge that flag. */
  if ((cmd == 3 || cmd == 4) && (kind == K_EVENT || kind == K_TIMER)) {
    int r = 0;
    if (cmd == 3) r = 2 /* O_RDWR */ | (g_fd[fd].nonblock ? 0x800 : 0);
    else g_fd[fd].nonblock = ((int)arg & 0x800) != 0;
    pthread_mutex_unlock(&g_fdmx);
    return r;
  }
  if ((cmd == 0 || cmd == 1030) && kind != K_NONE) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EINVAL;
    return -1;
  }
  const int r = fcntl_host(fd, cmd, arg);
  const int saved = errno;
  pthread_mutex_unlock(&g_fdmx);
  errno = saved;
  return r;
}

struct linux_stat {
  uint64_t st_dev, st_ino, st_nlink;
  uint32_t st_mode, st_uid, st_gid, pad0;
  uint64_t st_rdev;
  int64_t st_size, st_blksize, st_blocks;
  struct timespec st_atim, st_mtim, st_ctim;
  int64_t reserved[3];
};
static void stat_to_linux(const struct stat* h, struct linux_stat* l) {
  memset(l, 0, sizeof *l);
  l->st_dev = h->st_dev, l->st_ino = h->st_ino, l->st_nlink = h->st_nlink, l->st_mode = h->st_mode;
  l->st_uid = h->st_uid, l->st_gid = h->st_gid, l->st_rdev = h->st_rdev, l->st_size = h->st_size;
  l->st_blksize = h->st_blksize, l->st_blocks = h->st_blocks;
  l->st_atim = h->st_atim, l->st_mtim = h->st_mtim, l->st_ctim = h->st_ctim;
}
static int s_stat(const char* p, struct linux_stat* l) {
  struct stat h;
  const int r = stat(fix_path(p), &h);
  if (!r) stat_to_linux(&h, l);
  return r;
}
static int s_lstat(const char* p, struct linux_stat* l) {
  struct stat h;
  const int r = lstat(fix_path(p), &h);
  if (!r) stat_to_linux(&h, l);
  return r;
}
static int s_fstat(int fd, struct linux_stat* l) {
  struct stat h;
  const int r = fstat(fd, &h);
  if (!r) stat_to_linux(&h, l);
  return r;
}
struct linux_statvfs {
  unsigned long f_bsize, f_frsize;
  uint64_t f_blocks, f_bfree, f_bavail, f_files, f_ffree, f_favail;
  unsigned long f_fsid, f_flag, f_namemax;
  int spare[6];
};
static int s_statvfs(const char* p, struct linux_statvfs* l) {
  struct statvfs h;
  const int r = statvfs(p, &h);
  if (r) return r;
  memset(l, 0, sizeof *l);
  l->f_bsize = h.f_bsize, l->f_frsize = h.f_frsize, l->f_blocks = h.f_blocks, l->f_bfree = h.f_bfree;
  l->f_bavail = h.f_bavail, l->f_files = h.f_files, l->f_ffree = h.f_ffree, l->f_favail = h.f_favail;
  l->f_fsid = h.f_fsid, l->f_flag = h.f_flag & 1, l->f_namemax = h.f_namemax;
  return 0;
}
struct linux_statfs {
  long f_type, f_bsize;
  uint64_t f_blocks, f_bfree, f_bavail, f_files, f_ffree;
  int f_fsid[2];
  long f_namelen, f_frsize, f_flags, f_spare[4];
};
static int s_fstatfs(int fd, struct linux_statfs* l) {
  struct statfs h;
  const int r = fstatfs(fd, &h);
  if (r) return r;
  memset(l, 0, sizeof *l);
  l->f_type = 0xEF53; /* say ext4: a local disk */
  l->f_bsize = (long)h.f_bsize, l->f_blocks = h.f_blocks, l->f_bfree = h.f_bfree, l->f_bavail = h.f_bavail;
  l->f_files = h.f_files, l->f_ffree = h.f_ffree, l->f_namelen = 255, l->f_frsize = (long)h.f_bsize;
  return 0;
}

#ifdef SLX_PS5 /* FreeBSD 11 headers: no d_off */
#define SLX_DOFF(h) 0
#else
#define SLX_DOFF(h) (h)->d_off
#endif
#ifndef POLLRDHUP
#define POLLRDHUP 0 /* FreeBSD 11: none */
#endif
/* getdents64 through syscall(): FreeBSD dirents -> Linux struct linux_dirent64
 * { u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type; char d_name[]; } (8-byte aligned). */
long slx_getdents64(int fd, void* buf, size_t n) {
  char hb[4096];
  off_t base = 0;
  const ssize_t got = getdirentries(fd, hb, sizeof hb < n ? sizeof hb : n, &base);
  if (got <= 0) return got;
  size_t out = 0;
  for (ssize_t o = 0; o < got;) {
    const struct dirent* d = (const struct dirent*)(hb + o);
    if (!d->d_reclen) break;
    const size_t nl = strlen(d->d_name);
    const size_t rl = (19 + nl + 1 + 7) & ~(size_t)7;
    if (out + rl > n) break; /* the rest comes on the next call (we read at most n) */
    uint8_t* l = (uint8_t*)buf + out;
    memset(l, 0, rl);
    const uint64_t ino = d->d_fileno;
    const int64_t off = (int64_t)(out + rl);
    memcpy(l, &ino, 8);
    memcpy(l + 8, &off, 8);
    const uint16_t r16 = (uint16_t)rl;
    memcpy(l + 16, &r16, 2);
    l[18] = d->d_type;
    memcpy(l + 19, d->d_name, nl);
    out += rl;
    o += d->d_reclen;
  }
  return (long)out;
}

/* glibc x86-64 struct dirent: d_ino, d_off, d_reclen, d_type, d_name[256] */
struct linux_dirent { uint64_t d_ino; int64_t d_off; uint16_t d_reclen; uint8_t d_type; char d_name[256]; };
static __thread struct linux_dirent t_dent;
static struct linux_dirent* s_readdir(DIR* d) {
  struct dirent* h = readdir(d);
  if (!h) return 0;
  t_dent.d_ino = h->d_fileno, t_dent.d_off = SLX_DOFF(h), t_dent.d_reclen = sizeof t_dent, t_dent.d_type = h->d_type;
  snprintf(t_dent.d_name, sizeof t_dent.d_name, "%s", h->d_name);
  return &t_dent;
}
static int at_flags(int f) {
  int h = 0;
  if (f & 0x100) h |= AT_SYMLINK_NOFOLLOW;
  if (f & 0x200) h |= AT_REMOVEDIR;
  if (f & 0x400) h |= AT_SYMLINK_FOLLOW;
  return h;
}
static int s_unlinkat(int d, const char* p, int f) { return unlinkat(d, p, at_flags(f)); }
static int s_fchmodat(int d, const char* p, mode_t m, int f) { return fchmodat(d, p, m, at_flags(f)); }
static int s_utimensat(int d, const char* p, const struct timespec t[2], int f) { return utimensat(d, p, t, at_flags(f)); }
static long s_pathconf(const char* p, int n) {
  const int h = n == 3 ? _PC_NAME_MAX : n == 4 ? _PC_PATH_MAX : n == 5 ? _PC_PIPE_BUF : -1;
  if (h < 0) { errno = EINVAL; return -1; }
  return pathconf(p, h);
}
static ssize_t s_copy_file_range(int a, void* b, int c, void* d, size_t n, unsigned f) {
  (void)a, (void)b, (void)c, (void)d, (void)n, (void)f;
  errno = ENOSYS; /* callers fall back to read/write */
  return -1;
}
static ssize_t s_sendfile(int o, int i, void* off, size_t n) {
  (void)o, (void)i, (void)off, (void)n;
  errno = ENOSYS;
  return -1;
}

/* ---------------------------------------------------------------- memory */
static int mmap_flags(int f) {
  int h = f & 3; /* SHARED/PRIVATE */
  if (f & 0x10) h |= MAP_FIXED;
  if (f & 0x20) h |= MAP_ANON;
  if (f & 0x20000) h |= MAP_STACK;
  return h;
}
static void* s_mmap(void* a, size_t n, int prot, int f, int fd, off_t off) {
  return mmap(a, n, prot, mmap_flags(f), (f & 0x20) ? -1 : fd, off);
}
static int s_madvise(void* a, size_t n, int adv) {
  if (adv <= 4) return madvise(a, n, adv); /* NORMAL..DONTNEED match */
  if (adv == 8) return madvise(a, n, MADV_FREE);
  return 0; /* Linux-only hints (DONTDUMP, HUGEPAGE, ...) */
}
static int s_msync(void* a, size_t n, int f) { return msync(a, n, f & 2 ? MS_INVALIDATE : (f & 1 ? MS_ASYNC : 0)); }
static int s_mlock(const void* a, size_t n) { (void)a, (void)n; return 0; }

/* ---------------------------------------------------------------- tty / ioctl */
static int s_ioctl(int fd, unsigned long req, ...) {
  va_list ap;
  va_start(ap, req);
  void* arg = va_arg(ap, void*);
  va_end(ap);
  switch (req) {
    case 0x5421: {
      if (fd >= 0 && fd < MAXFD) {
        /* the virtual check and the host ioctl share one lock hold: a virtual eventfd cannot be
         * substituted between them (FIONBIO never blocks) */
        pthread_mutex_lock(&g_fdmx);
        const int kind = g_fd[fd].kind;
        if (kind == K_EVENT || kind == K_TIMER) {
          if (!arg) {
            pthread_mutex_unlock(&g_fdmx);
            errno = EFAULT;
            return -1;
          }
          g_fd[fd].nonblock = (*(int*)arg != 0);
          pthread_mutex_unlock(&g_fdmx);
          return 0; /* virtual: the backing pipe stays O_NONBLOCK */
        }
        const int r = ioctl(fd, FIONBIO, arg);
        const int saved = errno;
        pthread_mutex_unlock(&g_fdmx);
        errno = saved;
        return r;
      }
      return ioctl(fd, FIONBIO, arg);
    }
    case 0x541B: return ioctl(fd, FIONREAD, arg);
    case 0x5413: return ioctl(fd, TIOCGWINSZ, arg);
    default:
      if (slx_verbose) slx_log("ioctl(%d, 0x%lx) not supported", fd, req);
      errno = ENOTTY;
      return -1;
  }
}
static int s_tcgetattr(int fd, void* t) { (void)fd, (void)t; errno = ENOTTY; return -1; }
static int s_tcsetattr(int fd, int a, const void* t) { (void)fd, (void)a, (void)t; errno = ENOTTY; return -1; }

/* ================================================================== sockets */
#define L_AF_INET6 10
static int af_to_host(int a) { return a == L_AF_INET6 ? AF_INET6 : a; }
static int af_to_linux(int a) { return a == AF_INET6 ? L_AF_INET6 : a; }

/* Linux sockaddr: u16 family first. Host: u8 len, then u8 family. */
static socklen_t sa_to_host(const void* lin, socklen_t len, struct sockaddr_storage* h) {
  memset(h, 0, sizeof *h);
  if (!lin || len < 2) return 0;
  const uint16_t fam = *(const uint16_t*)lin;
  if (fam == 1) { /* AF_UNIX: path from offset 2 */
    struct sockaddr_un* u = (struct sockaddr_un*)h;
    u->sun_family = AF_UNIX;
    size_t n = len > 2 ? len - 2 : 0;
    if (n > sizeof u->sun_path - 1) n = sizeof u->sun_path - 1;
    memcpy(u->sun_path, (const char*)lin + 2, n);
    u->sun_len = (uint8_t)(2 + n);
    return (socklen_t)(2 + n);
  }
  memcpy(h, lin, len > sizeof *h ? sizeof *h : len);
  h->ss_family = (sa_family_t)af_to_host(fam);
  h->ss_len = (uint8_t)(fam == L_AF_INET6 ? sizeof(struct sockaddr_in6) : fam == 2 ? sizeof(struct sockaddr_in) : len);
  return h->ss_len;
}
static void sa_to_linux(const struct sockaddr* h, socklen_t hlen, void* lin, socklen_t* llen) {
  if (!lin || !llen) return;
  uint8_t tmp[128];
  memset(tmp, 0, sizeof tmp);
  socklen_t n;
  if (h->sa_family == AF_UNIX) {
    const struct sockaddr_un* u = (const struct sockaddr_un*)h;
    *(uint16_t*)tmp = 1;
    const size_t pl = hlen > 2 ? strnlen(u->sun_path, hlen - 2) : 0;
    memcpy(tmp + 2, u->sun_path, pl);
    n = (socklen_t)(2 + pl + (pl ? 1 : 0));
  } else {
    n = h->sa_family == AF_INET6 ? 28 : h->sa_family == AF_INET ? 16 : hlen;
    memcpy(tmp, h, n > sizeof tmp ? sizeof tmp : n);
    *(uint16_t*)tmp = (uint16_t)af_to_linux(h->sa_family);
  }
  memcpy(lin, tmp, *llen < n ? *llen : n);
  *llen = n;
}

static int stype_to_host(int t) {
  int h = t & 0xf;
  if (t & 0x800) h |= SOCK_NONBLOCK;
  if (t & 0x80000) h |= SOCK_CLOEXEC;
  return h;
}
static int s_socket(int d, int t, int p) {
  if (d != 1 && d != 2 && d != L_AF_INET6) { /* netlink, packet, alg, ... */
    slx_log("socket(domain %d, type 0x%x, proto %d): family not supported", d, t, p);
    errno = EAFNOSUPPORT;
    return -1;
  }
  return socket(af_to_host(d), stype_to_host(t), p);
}
static int s_socketpair(int d, int t, int p, int sv[2]) { return socketpair(af_to_host(d), stype_to_host(t), p, sv); }
static int s_bind(int fd, const void* a, socklen_t l) {
  struct sockaddr_storage h;
  const socklen_t hl = sa_to_host(a, l, &h);
  return bind(fd, (struct sockaddr*)&h, hl);
}
static int s_connect(int fd, const void* a, socklen_t l) {
  struct sockaddr_storage h;
  const socklen_t hl = sa_to_host(a, l, &h);
  return connect(fd, (struct sockaddr*)&h, hl);
}
static int s_accept(int fd, void* a, socklen_t* l) {
  struct sockaddr_storage h;
  socklen_t hl = sizeof h;
  const int r = accept(fd, (struct sockaddr*)&h, &hl);
  if (r >= 0 && a) sa_to_linux((struct sockaddr*)&h, hl, a, l);
  return r;
}
static int s_getsockname(int fd, void* a, socklen_t* l) {
  struct sockaddr_storage h;
  socklen_t hl = sizeof h;
  const int r = getsockname(fd, (struct sockaddr*)&h, &hl);
  if (!r) sa_to_linux((struct sockaddr*)&h, hl, a, l);
  return r;
}
static int s_getpeername(int fd, void* a, socklen_t* l) {
  struct sockaddr_storage h;
  socklen_t hl = sizeof h;
  const int r = getpeername(fd, (struct sockaddr*)&h, &hl);
  if (!r) sa_to_linux((struct sockaddr*)&h, hl, a, l);
  return r;
}
static int msg_flags(int f) {
  int h = f & 7; /* OOB, PEEK, DONTROUTE */
  if (f & 0x8) h |= MSG_CTRUNC;
  if (f & 0x20) h |= MSG_TRUNC;
  if (f & 0x40) h |= MSG_DONTWAIT;
  if (f & 0x80) h |= MSG_EOR;
  if (f & 0x100) h |= MSG_WAITALL;
  if (f & 0x4000) h |= MSG_NOSIGNAL;
  return h;
}
static int msg_flags_to_linux(int h) {
  int f = h & 7;
  if (h & MSG_CTRUNC) f |= 0x8;
  if (h & MSG_TRUNC) f |= 0x20;
  if (h & MSG_EOR) f |= 0x80;
  return f;
}
static ssize_t s_send(int fd, const void* b, size_t n, int f) { return send(fd, b, n, msg_flags(f)); }
static ssize_t s_recv(int fd, void* b, size_t n, int f) { return recv(fd, b, n, msg_flags(f)); }
static ssize_t s_sendto(int fd, const void* b, size_t n, int f, const void* a, socklen_t l) {
  struct sockaddr_storage h;
  const socklen_t hl = a ? sa_to_host(a, l, &h) : 0;
  return sendto(fd, b, n, msg_flags(f), a ? (struct sockaddr*)&h : 0, hl);
}
static ssize_t s_recvfrom(int fd, void* b, size_t n, int f, void* a, socklen_t* l) {
  struct sockaddr_storage h;
  socklen_t hl = sizeof h;
  const ssize_t r = recvfrom(fd, b, n, msg_flags(f), (struct sockaddr*)&h, &hl);
  if (r >= 0 && a && l) {
    if (hl) sa_to_linux((struct sockaddr*)&h, hl, a, l);
    else *l = 0;
  }
  return r;
}
struct linux_msghdr { void* name; uint32_t namelen; struct iovec* iov; size_t iovlen; void* control; size_t controllen; int flags; };
static ssize_t s_sendmsg(int fd, const struct linux_msghdr* m, int f) {
  struct sockaddr_storage h;
  struct msghdr hm;
  memset(&hm, 0, sizeof hm);
  if (m->name) hm.msg_name = &h, hm.msg_namelen = sa_to_host(m->name, m->namelen, &h);
  hm.msg_iov = m->iov, hm.msg_iovlen = (int)m->iovlen;
  if (m->controllen) {
    slx_log("sendmsg with ancillary data not supported");
    errno = EOPNOTSUPP;
    return -1;
  }
  return sendmsg(fd, &hm, msg_flags(f));
}
static ssize_t s_recvmsg(int fd, struct linux_msghdr* m, int f) {
  struct sockaddr_storage h;
  struct msghdr hm;
  memset(&hm, 0, sizeof hm);
  if (m->name) hm.msg_name = &h, hm.msg_namelen = sizeof h;
  hm.msg_iov = m->iov, hm.msg_iovlen = (int)m->iovlen;
  const ssize_t r = recvmsg(fd, &hm, msg_flags(f));
  if (r >= 0) {
    if (m->name) sa_to_linux((struct sockaddr*)&h, hm.msg_namelen, m->name, &m->namelen);
    m->controllen = 0;
    m->flags = msg_flags_to_linux(hm.msg_flags);
  }
  return r;
}

/* socket options: returns 0 and sets hl/ho, or -1 if unknown */
static int sockopt_to_host(int l, int o, int* hl, int* ho) {
  if (l == 1) { /* SOL_SOCKET */
    *hl = SOL_SOCKET;
    switch (o) {
      case 2: *ho = SO_REUSEADDR; return 0;
      case 3: *ho = SO_TYPE; return 0;
      case 4: *ho = SO_ERROR; return 0;
      case 6: *ho = SO_BROADCAST; return 0;
      case 7: *ho = SO_SNDBUF; return 0;
      case 8: *ho = SO_RCVBUF; return 0;
      case 9: *ho = SO_KEEPALIVE; return 0;
      case 13: *ho = SO_LINGER; return 0;
      case 15: *ho = SO_REUSEPORT; return 0;
      case 20: *ho = SO_RCVTIMEO; return 0;
      case 21: *ho = SO_SNDTIMEO; return 0;
      case 30: *ho = SO_ACCEPTCONN; return 0;
    }
  } else if (l == IPPROTO_TCP) {
    *hl = IPPROTO_TCP;
    switch (o) {
      case 1: *ho = TCP_NODELAY; return 0;
      case 4: *ho = TCP_KEEPIDLE; return 0;
      case 5: *ho = TCP_KEEPINTVL; return 0;
      case 6: *ho = TCP_KEEPCNT; return 0;
    }
  } else if (l == IPPROTO_IP) {
    *hl = IPPROTO_IP;
    switch (o) {
      case 1: *ho = IP_TOS; return 0;
      case 2: *ho = IP_TTL; return 0;
      case 32: *ho = IP_MULTICAST_IF; return 0;
      case 33: *ho = IP_MULTICAST_TTL; return 0;
      case 34: *ho = IP_MULTICAST_LOOP; return 0;
      case 35: *ho = IP_ADD_MEMBERSHIP; return 0;
      case 36: *ho = IP_DROP_MEMBERSHIP; return 0;
    }
  } else if (l == IPPROTO_IPV6) {
    *hl = IPPROTO_IPV6;
    switch (o) {
      case 16: *ho = IPV6_UNICAST_HOPS; return 0;
      case 17: *ho = IPV6_MULTICAST_IF; return 0;
      case 18: *ho = IPV6_MULTICAST_HOPS; return 0;
      case 19: *ho = IPV6_MULTICAST_LOOP; return 0;
      case 20: *ho = IPV6_JOIN_GROUP; return 0;
      case 21: *ho = IPV6_LEAVE_GROUP; return 0;
      case 26: *ho = IPV6_V6ONLY; return 0;
    }
  }
  return -1;
}
static int s_setsockopt(int fd, int l, int o, const void* v, socklen_t n) {
  int hl, ho;
  if (sockopt_to_host(l, o, &hl, &ho)) {
    if (slx_verbose) slx_log("setsockopt(level %d, opt %d) ignored", l, o);
    return 0; /* Linux-only tuning (TCP_USER_TIMEOUT, SO_PRIORITY, ...) */
  }
  if (hl == IPPROTO_IP && (ho == IP_MULTICAST_LOOP || ho == IP_MULTICAST_TTL) && n == sizeof(int)) {
    const unsigned char c = (unsigned char)*(const int*)v; /* FreeBSD wants a byte */
    return setsockopt(fd, hl, ho, &c, 1);
  }
  return setsockopt(fd, hl, ho, v, n);
}
static int s_getsockopt(int fd, int l, int o, void* v, socklen_t* n) {
  int hl, ho;
  if (sockopt_to_host(l, o, &hl, &ho)) { errno = ENOPROTOOPT; return -1; }
  const int r = getsockopt(fd, hl, ho, v, n);
  if (!r && hl == SOL_SOCKET && ho == SO_ERROR && *n >= sizeof(int)) *(int*)v = slx_errno_to_linux(*(int*)v);
  return r;
}

/* getaddrinfo: Linux struct addrinfo has ai_addr before ai_canonname (FreeBSD: after) */
struct linux_addrinfo {
  int ai_flags, ai_family, ai_socktype, ai_protocol;
  uint32_t ai_addrlen;
  void* ai_addr;
  char* ai_canonname;
  struct linux_addrinfo* ai_next;
};
#ifndef SLX_PS5
static int eai_to_linux(int e) {
  switch (e) {
    case 0: return 0;
    case EAI_AGAIN: return -3;
    case EAI_BADFLAGS: return -1;
    case EAI_FAIL: return -4;
    case EAI_FAMILY: return -6;
    case EAI_MEMORY: return -10;
    case EAI_NONAME: return -2;
    case EAI_SERVICE: return -8;
    case EAI_SOCKTYPE: return -7;
    case EAI_SYSTEM: return -11;
    default: return -4;
  }
}
#endif
/* Minimal DNS client (A records) for hosts without a usable resolver config: the PS5
 * payload sandbox has no /etc/resolv.conf. Enabled by SLX_DNS=<server IPv4>. */
static uint64_t mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
static int dns_a(const char* server, const char* name, uint32_t* out, int max) {
  if (!server || !*server || !name || !*name || !out || max <= 0) return 0;
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET, a.sin_port = htons(53);
  if (inet_pton(AF_INET, server, &a.sin_addr) != 1) return 0;
  uint8_t q[512], r[1500];
  size_t n = 12;
  const uint16_t id = (uint16_t)arc4random();
  memset(q, 0, 12);
  q[0] = id >> 8, q[1] = id & 0xff, q[2] = 1 /* RD */, q[5] = 1 /* QDCOUNT */;
  for (const char* p = name; *p;) {
    const char* dot = strchr(p, '.');
    const size_t l = dot ? (size_t)(dot - p) : strlen(p);
    if (!l || l > 63 || n + l + 6 > sizeof q) return 0;
    q[n++] = (uint8_t)l;
    memcpy(q + n, p, l), n += l;
    p += l + (dot ? 1 : 0);
  }
  q[n++] = 0, q[n++] = 0, q[n++] = 1, q[n++] = 0, q[n++] = 1; /* type A, class IN */
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return 0;
  const int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) { close(fd); return 0; }
  /* Connected UDP: the kernel only accepts replies from the DNS server. */
  if (connect(fd, (struct sockaddr*)&a, sizeof a) < 0) { close(fd); return 0; }
  int found = 0;
  const uint64_t deadline = mono_ms() + 6000;
  for (int attempt = 0; attempt < 3 && !found; ++attempt) {
    const uint64_t now = mono_ms();
    if (now >= deadline) break;
    uint64_t end = now + 2000;
    if (end > deadline) end = deadline;
    ssize_t sn = -1;
    for (;;) {
      sn = send(fd, q, n, 0);
      if (sn >= 0) break;
      if (errno == EINTR) {
        if (mono_ms() >= deadline) break;
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        const uint64_t t = mono_ms();
        const uint64_t lim = end < deadline ? end : deadline;
        if (t >= lim) break;
        struct pollfd pfo = {fd, POLLOUT, 0};
        const int pr = poll(&pfo, 1, (int)(lim - t));
        if (pr < 0) {
          if (errno == EINTR) continue;
          break;
        }
        if (pr == 0) break;
        if (pfo.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        continue; /* POLLOUT: retry the send instead of wasting the attempt */
      }
      break;
    }
    if (sn < 0) continue;
    while (!found) {
      const uint64_t t = mono_ms();
      if (t >= end || t >= deadline) break;
      uint64_t lim = end < deadline ? end : deadline;
      const int rem = lim > t ? (int)(lim - t) : 0;
      if (rem <= 0) break;
      struct pollfd pf = {fd, POLLIN, 0};
      const int pr = poll(&pf, 1, rem);
      if (pr < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (pr == 0) break;
      if (!(pf.revents & (POLLIN | POLLERR | POLLHUP))) continue;
      const ssize_t rl = recv(fd, r, sizeof r, 0);
      if (rl < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        break;
      }
      if (rl < 12 || (r[2] & 0x80) == 0 || r[0] != q[0] || r[1] != q[1]) continue;
      if (r[3] & 0xf) break; /* server error response: try the next attempt */
      const int an = r[6] << 8 | r[7];
      size_t o = n; /* skip the echoed question (same bytes we sent) */
      for (int i = 0; i < an && o + 12 <= (size_t)rl && found < max; ++i) {
        while (o < (size_t)rl && r[o] && !(r[o] & 0xc0)) o += r[o] + 1u; /* name labels */
        o += o < (size_t)rl && (r[o] & 0xc0) ? 2 : 1;                     /* pointer or end */
        if (o + 10 > (size_t)rl) break;
        const int type = r[o] << 8 | r[o + 1], len = r[o + 8] << 8 | r[o + 9];
        o += 10;
        if (type == 1 && len == 4 && o + 4 <= (size_t)rl) memcpy(&out[found++], r + o, 4);
        o += (size_t)len;
      }
      break; /* one matching response per attempt */
    }
  }
  close(fd);
  return found;
}

static int service_port(const char* svc, uint16_t* port) {
  if (!svc || !*svc) { *port = 0; return 0; }
  if (svc[0] < '0' || svc[0] > '9') return -1;
  char* end = 0;
  errno = 0;
  const unsigned long v = strtoul(svc, &end, 10);
  if (errno || !end || *end || v > 65535u) return -1;
  *port = (uint16_t)v;
  return 0;
}
static void free_ai_list(struct linux_addrinfo* a) {
  while (a) {
    struct linux_addrinfo* n = a->ai_next;
    free(a->ai_canonname);
    free(a);
    a = n;
  }
}
typedef struct ai_list { struct linux_addrinfo* head; struct linux_addrinfo** tail; } ai_list;
static void ai_list_init(ai_list* l) { l->head = 0, l->tail = &l->head; }
static struct linux_addrinfo* ai_new(int family, const void* addr, uint16_t port, int socktype, int protocol) {
  const int v6 = family == AF_INET6;
  const size_t alen = v6 ? 28 : 16;
  struct linux_addrinfo* l = calloc(1, sizeof *l + alen);
  if (!l) return 0;
  l->ai_family = af_to_linux(family);
  l->ai_socktype = socktype;
  l->ai_protocol = protocol;
  l->ai_addr = (uint8_t*)(l + 1);
  l->ai_addrlen = (uint32_t)alen;
  uint8_t* sa = (uint8_t*)l->ai_addr;
  const int lfam = af_to_linux(family);
  sa[0] = (uint8_t)lfam, sa[1] = (uint8_t)(lfam >> 8);
  sa[2] = (uint8_t)(port >> 8), sa[3] = (uint8_t)port;
  if (v6) memcpy(sa + 8, addr, 16);
  else memcpy(sa + 4, addr, 4);
  return l;
}
static int ai_push(ai_list* L, int family, const void* addr, uint16_t port, int socktype, int protocol) {
  struct linux_addrinfo* l = ai_new(family, addr, port, socktype, protocol);
  if (!l) return -10; /* Linux EAI_MEMORY */
  *L->tail = l;
  L->tail = &l->ai_next;
  return 0;
}
static int emit_addr(ai_list* L, int family, const void* addr, uint16_t port, int socktype, int protocol) {
  if (socktype) {
    const int p = protocol ? protocol : socktype == 1 ? IPPROTO_TCP : socktype == 2 ? IPPROTO_UDP : 0;
    return ai_push(L, family, addr, port, socktype, p);
  }
  int e = ai_push(L, family, addr, port, 1, IPPROTO_TCP);
  if (e) return e;
  return ai_push(L, family, addr, port, 2, IPPROTO_UDP);
}

static int s_getaddrinfo(const char* node, const char* svc, const struct linux_addrinfo* lh, struct linux_addrinfo** res) {
  if (!res) return -10;
  *res = 0;
  const int family = lh ? lh->ai_family : 0;
  const int flags = lh ? lh->ai_flags : 0;
  const int socktype = lh ? (lh->ai_socktype & 0xf) : 0;
  const int protocol = lh ? lh->ai_protocol : 0;
  if (family != 0 && family != AF_INET && family != L_AF_INET6) return -6; /* EAI_FAMILY */
  if (socktype && socktype != 1 && socktype != 2) return -7;              /* EAI_SOCKTYPE */
  uint16_t port = 0;
  if (!service_port(svc, &port)) {
    /* numeric service parsed */
  } else if (svc && *svc) {
    return -8; /* EAI_SERVICE */
  }
  static const uint8_t any4[4] = {0, 0, 0, 0};
  static const uint8_t loop4[4] = {127, 0, 0, 1};
  static const uint8_t any6[16] = {0};
  static const uint8_t loop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  ai_list L;
  ai_list_init(&L);
  int e = 0;
  if (!node) {
    if (family == 0 || family == AF_INET) {
      e = emit_addr(&L, AF_INET, (flags & 0x1) ? any4 : loop4, port, socktype, protocol);
    }
    if (!e && (family == 0 || family == L_AF_INET6)) {
      e = emit_addr(&L, AF_INET6, (flags & 0x1) ? any6 : loop6, port, socktype, protocol);
    }
    if (e || !L.head) { free_ai_list(L.head); return e ? e : -2; }
    *res = L.head;
    return 0;
  }
  struct in_addr v4;
  struct in6_addr v6;
  const int node_v4 = inet_pton(AF_INET, node, &v4) == 1;
  const int node_v6 = !node_v4 && inet_pton(AF_INET6, node, &v6) == 1;
  if (node_v4) {
    if (family == L_AF_INET6) {
      if (!(flags & 0x18)) return -2; /* EAI_NONAME unless AI_V4MAPPED/AI_ALL */
      uint8_t mapped[16] = {0};
      mapped[10] = 0xff, mapped[11] = 0xff;
      memcpy(mapped + 12, &v4, 4);
      e = emit_addr(&L, AF_INET6, mapped, port, socktype, protocol);
    } else {
      e = emit_addr(&L, AF_INET, &v4, port, socktype, protocol);
    }
    if (e || !L.head) { free_ai_list(L.head); return e ? e : -2; }
    *res = L.head;
    return 0;
  }
  if (node_v6) {
    if (family == AF_INET) return -2;
    e = emit_addr(&L, AF_INET6, &v6, port, socktype, protocol);
    if (e || !L.head) { free_ai_list(L.head); return e ? e : -2; }
    *res = L.head;
    return 0;
  }
  if (flags & 0x4) return -2; /* AI_NUMERICHOST */
  if (slx_streq(node, "localhost") || slx_streq(node, "localhost.")) {
    if (family == L_AF_INET6) e = emit_addr(&L, AF_INET6, loop6, port, socktype, protocol);
    else e = emit_addr(&L, AF_INET, loop4, port, socktype, protocol);
    if (e || !L.head) { free_ai_list(L.head); return e ? e : -2; }
    *res = L.head;
    return 0;
  }
#ifdef SLX_PS5
  if (family == L_AF_INET6) return -2; /* A-only resolver cannot answer IPv6-only */
  {
    const char* dns = getenv("SLX_DNS");
    struct in_addr server;
    if (!dns || !*dns || inet_pton(AF_INET, dns, &server) != 1) return -3; /* EAI_AGAIN */
    uint32_t ips[8];
    const int nip = dns_a(dns, node, ips, 8);
    if (nip <= 0) return -2;
    for (int i = 0; i < nip; ++i) {
      e = emit_addr(&L, AF_INET, &ips[i], port, socktype, protocol);
      if (e) { free_ai_list(L.head); return -10; }
    }
    if (!L.head) return -2;
    *res = L.head;
    return 0;
  }
#else
  const char* dns = getenv("SLX_DNS");
  if (dns && *dns && family != L_AF_INET6) {
    uint32_t ips[8];
    const int nip = dns_a(dns, node, ips, 8);
    if (nip <= 0) return -2;
    for (int i = 0; i < nip; ++i) {
      e = emit_addr(&L, AF_INET, &ips[i], port, socktype, protocol);
      if (e) { free_ai_list(L.head); return -10; }
    }
    if (!L.head) return -2;
    *res = L.head;
    return 0;
  }
  struct addrinfo hints, *hr = 0;
  memset(&hints, 0, sizeof hints);
  if (lh) {
    int f = lh->ai_flags & 7; /* PASSIVE, CANONNAME, NUMERICHOST */
    if (lh->ai_flags & 0x8) f |= AI_V4MAPPED;
    if (lh->ai_flags & 0x10) f |= AI_ALL;
    if (lh->ai_flags & 0x20) f |= AI_ADDRCONFIG;
    if (lh->ai_flags & 0x400) f |= AI_NUMERICSERV;
    hints.ai_flags = f;
    hints.ai_family = af_to_host(lh->ai_family);
    hints.ai_socktype = lh->ai_socktype & 0xf, hints.ai_protocol = lh->ai_protocol;
  }
  const int he = getaddrinfo(node, svc, lh ? &hints : 0, &hr);
  if (he) {
    if (he == EAI_SYSTEM) errno = errno;
    return eai_to_linux(he);
  }
  for (struct addrinfo* a = hr; a; a = a->ai_next) {
    if (a->ai_family != AF_INET && a->ai_family != AF_INET6) continue;
    struct linux_addrinfo* l = calloc(1, sizeof *l + 128);
    if (!l) { freeaddrinfo(hr); free_ai_list(L.head); return -10; }
    l->ai_flags = 0, l->ai_family = af_to_linux(a->ai_family), l->ai_socktype = a->ai_socktype;
    l->ai_protocol = a->ai_protocol;
    l->ai_addr = (uint8_t*)(l + 1);
    socklen_t ll = 128;
    sa_to_linux(a->ai_addr, a->ai_addrlen, l->ai_addr, &ll);
    l->ai_addrlen = ll;
    if (a->ai_canonname) l->ai_canonname = strdup(a->ai_canonname);
    *L.tail = l, L.tail = &l->ai_next;
  }
  freeaddrinfo(hr);
  if (!L.head) return -2;
  *res = L.head;
  return 0;
#endif
}
static void s_freeaddrinfo(struct linux_addrinfo* a) { free_ai_list(a); }
static const char* s_gai_strerror(int e) {
  if (e == -12) return "Argument buffer overflow"; /* EAI_OVERFLOW */
  static const struct { int l, h; } m[] = {{-1, EAI_BADFLAGS}, {-2, EAI_NONAME}, {-3, EAI_AGAIN}, {-4, EAI_FAIL},
                                           {-6, EAI_FAMILY}, {-7, EAI_SOCKTYPE}, {-8, EAI_SERVICE}, {-10, EAI_MEMORY},
                                           {-11, EAI_SYSTEM}};
  for (size_t i = 0; i < sizeof m / sizeof m[0]; ++i)
    if (m[i].l == e) return gai_strerror(m[i].h);
  return "unknown resolver error";
}
static int s_getnameinfo(const void* sa, socklen_t sl, char* host, socklen_t hl, char* serv, socklen_t svl, int f) {
#ifdef SLX_PS5
  if (!sa || sl < 2) return -6; /* EAI_FAMILY */
  if (f & 8) return -2;         /* NI_NAMEREQD, no blocking reverse DNS */
  struct sockaddr_storage h;
  const socklen_t l = sa_to_host(sa, sl, &h);
  if (l < 2) return -6;
  char ip[64];
  unsigned port = 0;
  if (h.ss_family == AF_INET) {
    if (sl < 16) return -6;
    const struct sockaddr_in* a = (const struct sockaddr_in*)&h;
    if (!inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip)) return -6;
    port = ntohs(a->sin_port);
  } else if (h.ss_family == AF_INET6) {
    if (sl < 28) return -6;
    const struct sockaddr_in6* a = (const struct sockaddr_in6*)&h;
    if (!inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof ip)) return -6;
    port = ntohs(a->sin6_port);
  } else {
    return -6;
  }
  if (host && hl) {
    const size_t n = strlen(ip) + 1;
    if (n > hl) return -12; /* EAI_OVERFLOW */
    memcpy(host, ip, n);
  }
  if (serv && svl) {
    char pb[16];
    const int n = snprintf(pb, sizeof pb, "%u", port);
    if (n < 0 || (size_t)n + 1 > svl) return -12;
    memcpy(serv, pb, (size_t)n + 1);
  }
  return 0;
#else
  struct sockaddr_storage h;
  const socklen_t l = sa_to_host(sa, sl, &h);
  return eai_to_linux(getnameinfo((struct sockaddr*)&h, l, host, hl, serv, svl, f));
#endif
}
#ifdef SLX_PS5
static __thread struct hostent t_hostent;
static __thread char t_hent_name[256];
static __thread uint8_t t_hent_addr[4];
static __thread char* t_hent_addr_list[2];
static __thread char* t_hent_aliases[1];
static struct hostent* s_gethostbyname(const char* n) {
  if (!n || !*n) return 0;
  uint8_t ip[4];
  if (inet_pton(AF_INET, n, ip) != 1) {
    if (slx_streq(n, "localhost") || slx_streq(n, "localhost.")) {
      ip[0] = 127, ip[1] = 0, ip[2] = 0, ip[3] = 1;
    } else {
      const char* dns = getenv("SLX_DNS");
      struct in_addr server;
      if (!dns || !*dns || inet_pton(AF_INET, dns, &server) != 1) return 0;
      uint32_t ips[1];
      if (dns_a(dns, n, ips, 1) <= 0) return 0;
      memcpy(ip, &ips[0], 4);
    }
  }
  snprintf(t_hent_name, sizeof t_hent_name, "%s", n);
  memcpy(t_hent_addr, ip, 4);
  t_hent_addr_list[0] = (char*)t_hent_addr, t_hent_addr_list[1] = 0;
  t_hent_aliases[0] = 0;
  t_hostent.h_name = t_hent_name;
  t_hostent.h_aliases = t_hent_aliases;
  t_hostent.h_addrtype = af_to_linux(AF_INET);
  t_hostent.h_length = 4;
  t_hostent.h_addr_list = t_hent_addr_list;
  return &t_hostent;
}
#else
static struct hostent* s_gethostbyname(const char* n) {
  struct hostent* h = gethostbyname(n);
  if (h) h->h_addrtype = af_to_linux(h->h_addrtype);
  return h;
}
#endif
static const char* s_inet_ntop(int af, const void* src, char* dst, socklen_t n) { return inet_ntop(af_to_host(af), src, dst, n); }
static int s_inet_pton(int af, const char* src, void* dst) { return inet_pton(af_to_host(af), src, dst); }

/* getifaddrs: same struct shape; convert addresses, keep only IPv4/IPv6 */
struct linux_ifaddrs {
  struct linux_ifaddrs* ifa_next;
  char* ifa_name;
  unsigned ifa_flags;
  void *ifa_addr, *ifa_netmask, *ifa_broadaddr, *ifa_data;
};
static unsigned iff_to_linux(unsigned h) {
  unsigned f = h & 0xfff & ~0x800u;
  if (h & IFF_MULTICAST) f |= 0x1000;
  return f;
}
static int s_getifaddrs(struct linux_ifaddrs** out) {
  struct ifaddrs* hr;
  if (getifaddrs(&hr)) return -1;
  struct linux_ifaddrs *head = 0, **tail = &head;
  for (struct ifaddrs* a = hr; a; a = a->ifa_next) {
    if (!a->ifa_addr || (a->ifa_addr->sa_family != AF_INET && a->ifa_addr->sa_family != AF_INET6)) continue;
    struct linux_ifaddrs* l = calloc(1, sizeof *l + 3 * 32 + IFNAMSIZ);
    uint8_t* blk = (uint8_t*)(l + 1);
    l->ifa_name = (char*)blk + 96;
    snprintf(l->ifa_name, IFNAMSIZ, "%s", a->ifa_name);
    l->ifa_flags = iff_to_linux(a->ifa_flags);
    socklen_t n = 32;
    l->ifa_addr = blk, sa_to_linux(a->ifa_addr, a->ifa_addr->sa_len, blk, &n);
    if (a->ifa_netmask) n = 32, l->ifa_netmask = blk + 32, sa_to_linux(a->ifa_netmask, a->ifa_netmask->sa_len, blk + 32, &n);
    if (a->ifa_broadaddr && (a->ifa_flags & IFF_BROADCAST))
      n = 32, l->ifa_broadaddr = blk + 64, sa_to_linux(a->ifa_broadaddr, a->ifa_broadaddr->sa_len, blk + 64, &n);
    *tail = l, tail = &l->ifa_next;
  }
  freeifaddrs(hr);
  *out = head;
  return 0;
}
static void s_freeifaddrs(struct linux_ifaddrs* a) {
  while (a) {
    struct linux_ifaddrs* n = a->ifa_next;
    free(a);
    a = n;
  }
}

static short pollev_to_host(short e) {
  short h = e & (POLLIN | POLLPRI | POLLOUT | POLLERR | POLLHUP | POLLNVAL | POLLRDNORM | POLLRDBAND);
  if (e & 0x100) h |= POLLWRNORM;
  if (e & 0x200) h |= POLLWRBAND;
  if (e & 0x2000) h |= POLLRDHUP;
  return h;
}
static short pollev_to_linux(short h) {
  short e = h & (POLLIN | POLLPRI | POLLOUT | POLLERR | POLLHUP | POLLNVAL | POLLRDNORM | POLLRDBAND);
  if (h & POLLWRBAND) e |= 0x200;
  if (h & POLLRDHUP) e |= 0x2000;
  return e;
}

/* ================================================================== eventfd / timerfd / epoll */
typedef struct { int ep; uint32_t ep_gen; uint32_t events; uint64_t data; } epreg;
#define MAXREG 4
static epreg g_reg[MAXFD][MAXREG];
static uint8_t g_nreg[MAXFD];
static int fd_kind(int fd) {
  if (fd < 0 || fd >= MAXFD) return K_NONE;
  pthread_mutex_lock(&g_fdmx);
  const int k = g_fd[fd].kind;
  pthread_mutex_unlock(&g_fdmx);
  return k;
}

static int s_eventfd(unsigned init, int flags) {
  int p[2];
  /* g_fdmx spans host fd allocation, init and publication, so a concurrent close or dup2
   * can never reach the private wake pipe (p[1]) or the slot before its entry is published. */
  pthread_mutex_lock(&g_fdmx);
  if (pipe2(p, O_CLOEXEC | O_NONBLOCK)) {
    const int saved = errno;
    pthread_mutex_unlock(&g_fdmx);
    errno = saved;
    return -1;
  }
  if (!(flags & 0x80000)) fcntl(p[0], F_SETFD, 0);
  if (p[0] >= MAXFD) {
    close(p[0]), close(p[1]);
    pthread_mutex_unlock(&g_fdmx);
    errno = EMFILE;
    return -1;
  }
  const uint32_t gen = g_fd[p[0]].gen + 1; /* unique generation for poll revalidation */
  g_fd[p[0]] = (fdinfo){K_EVENT, (uint8_t)(flags & 1), (uint8_t)((flags & 0x800) != 0), gen, p[1], init};
  if (init) (void)!write(p[1], "x", 1);
  pthread_mutex_unlock(&g_fdmx);
  return p[0];
}
static ssize_t eventfd_read(int fd, void* buf, size_t n) {
  if (n < 8) { errno = EINVAL; return -1; }
  if (fd < 0 || fd >= MAXFD) { errno = EBADF; return -1; }
  uint32_t gen = 0;
  int have_gen = 0;
  for (;;) {
    pthread_mutex_lock(&g_fdmx);
    fdinfo* e = &g_fd[fd];
    /* Revalidate kind and generation after every poll wake: close + fd reuse
     * could otherwise inspect an unrelated entry (or a recycled eventfd). */
    if (e->kind != K_EVENT || (have_gen && e->gen != gen)) {
      pthread_mutex_unlock(&g_fdmx);
      errno = EBADF;
      return -1;
    }
    if (e->count) {
      uint64_t v = e->sem ? 1 : e->count;
      e->count -= v;
      if (!e->count) {
        char drain[64];
        while (read(fd, drain, sizeof drain) > 0) {}
      }
      pthread_mutex_unlock(&g_fdmx);
      memcpy(buf, &v, 8);
      return 8;
    }
    const int nb = e->nonblock;
    gen = e->gen;
    have_gen = 1;
    pthread_mutex_unlock(&g_fdmx);
    if (nb) { errno = EAGAIN; return -1; }
    /* Bounded poll: wake periodically to re-acquire g_fdmx and revalidate the
     * fd kind+generation at the top of the loop, so a close + reuse can never
     * leave a reader blocked forever on an unrelated (or recycled) fd. */
    struct pollfd p = {fd, POLLIN, 0};
    int r;
    do {
      r = poll(&p, 1, 250);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -1;
    if (r == 0) continue;
    if (p.revents & (POLLNVAL | POLLERR | POLLHUP)) {
      errno = EBADF;
      return -1;
    }
  }
}
static ssize_t eventfd_write(int fd, const void* buf, size_t n) {
  if (n < 8) { errno = EINVAL; return -1; }
  uint64_t v;
  memcpy(&v, buf, 8);
  if (v == UINT64_MAX) { errno = EINVAL; return -1; } /* Linux never allows this write */
  if (fd < 0 || fd >= MAXFD) { errno = EBADF; return -1; }
  pthread_mutex_lock(&g_fdmx);
  fdinfo* e = &g_fd[fd];
  if (e->kind != K_EVENT) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EBADF;
    return -1;
  }
  /* Overflow guard: without it the uint64 counter could wrap to 0 while the
   * readiness pipe still holds a byte (or stay readable forever). */
  if (v > UINT64_MAX - 1 - e->count) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EAGAIN;
    return -1;
  }
  const int was0 = e->count == 0;
  e->count += v;
  if (was0 && e->count) (void)!write(e->wfd, "x", 1);
  pthread_mutex_unlock(&g_fdmx);
  return 8;
}

/* timerfd = a kqueue holding one EVFILT_TIMER; a kqueue is itself pollable */
static int s_timerfd_create(int clk, int flags) {
  (void)clk;
  /* g_fdmx spans kqueue allocation and publication (see s_eventfd). */
  pthread_mutex_lock(&g_fdmx);
  const int kq = kqueue();
  if (kq < 0) {
    const int saved = errno;
    pthread_mutex_unlock(&g_fdmx);
    errno = saved;
    return -1;
  }
  if (flags & 0x80000) fcntl(kq, F_SETFD, FD_CLOEXEC);
  if (kq >= MAXFD) {
    close(kq);
    pthread_mutex_unlock(&g_fdmx);
    errno = EMFILE;
    return -1;
  }
  const uint32_t gen = g_fd[kq].gen + 1;
  g_fd[kq] = (fdinfo){K_TIMER, 0, (uint8_t)((flags & 0x800) != 0), gen, -1, 0};
  pthread_mutex_unlock(&g_fdmx);
  return kq;
}
struct linux_itimerspec { struct timespec it_interval, it_value; };
static int s_timerfd_settime(int fd, int flags, const struct linux_itimerspec* nv, struct linux_itimerspec* old) {
  if (!nv) { errno = EFAULT; return -1; }
  if (old) memset(old, 0, sizeof *old);
  int64_t first = nv->it_value.tv_sec * 1000000000ll + nv->it_value.tv_nsec;
  const int64_t ival = nv->it_interval.tv_sec * 1000000000ll + nv->it_interval.tv_nsec;
  if (first && (flags & 1)) { /* TFD_TIMER_ABSTIME */
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    first -= now.tv_sec * 1000000000ll + now.tv_nsec;
    if (first < 1) first = 1;
  }
  if (first && ival && ival != first && slx_verbose)
    slx_log("timerfd: first %lld ns != interval %lld ns", (long long)first, (long long)ival);
  /* kind check and kevent arm/disarm under one lock: no close+reuse in between */
  pthread_mutex_lock(&g_fdmx);
  if (fd < 0 || fd >= MAXFD || g_fd[fd].kind != K_TIMER) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EINVAL;
    return -1;
  }
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_TIMER, EV_DELETE, 0, 0, 0);
  kevent(fd, &ev, 1, 0, 0, 0);
  int rc = 0;
  if (first) { /* zero first expiry disarms */
    EV_SET(&ev, 1, EVFILT_TIMER, EV_ADD | (ival ? 0 : EV_ONESHOT), NOTE_NSECONDS, ival ? ival : first, 0);
    rc = kevent(fd, &ev, 1, 0, 0, 0) < 0 ? -1 : 0;
  }
  pthread_mutex_unlock(&g_fdmx);
  return rc;
}
/* Mirrors eventfd_read: revalidate kind and generation under g_fdmx after every wake, poll
 * with a bound so a close + reuse can never strand the reader on an unrelated fd. */
static ssize_t timerfd_read(int fd, void* buf, size_t n) {
  if (n < 8) { errno = EINVAL; return -1; }
  if (fd < 0 || fd >= MAXFD) { errno = EBADF; return -1; }
  const struct timespec zero = {0, 0};
  uint32_t gen = 0;
  int have_gen = 0;
  for (;;) {
    struct kevent ev;
    pthread_mutex_lock(&g_fdmx);
    const fdinfo* e = &g_fd[fd];
    if (e->kind != K_TIMER || (have_gen && e->gen != gen)) {
      pthread_mutex_unlock(&g_fdmx);
      errno = EBADF;
      return -1;
    }
    const int nb = e->nonblock;
    gen = e->gen;
    have_gen = 1;
    const int r = kevent(fd, 0, 0, &ev, 1, &zero); /* zero timeout: never blocks under the lock */
    pthread_mutex_unlock(&g_fdmx);
    if (r > 0) {
      const uint64_t v = (uint64_t)ev.data;
      memcpy(buf, &v, 8);
      return 8;
    }
    if (r < 0) return -1;
    if (nb) { errno = EAGAIN; return -1; }
    struct pollfd p = {fd, POLLIN, 0};
    int pr;
    do {
      pr = poll(&p, 1, 250);
    } while (pr < 0 && errno == EINTR);
    if (pr < 0) return -1;
    if (pr == 0) continue;
    if (p.revents & (POLLNVAL | POLLERR | POLLHUP)) {
      errno = EBADF;
      return -1;
    }
  }
}

static ssize_t s_read(int fd, void* b, size_t n) {
  switch (fd_kind(fd)) {
    case K_EVENT: return eventfd_read(fd, b, n);
    case K_TIMER: return timerfd_read(fd, b, n);
    default: return read(fd, b, n);
  }
}
static ssize_t s_write(int fd, const void* b, size_t n) {
  return fd_kind(fd) == K_EVENT ? eventfd_write(fd, b, n) : write(fd, b, n);
}
/* g_fdmx must be held: drop the virtual state of fd. The generation bump makes any poller
 * that revalidates see a different object. Call before the host object goes away. */
static void fd_forget_locked(int fd) {
  if (g_fd[fd].kind == K_EVENT && g_fd[fd].wfd >= 0) close(g_fd[fd].wfd);
  g_fd[fd].kind = K_NONE;
  g_fd[fd].sem = 0;
  g_fd[fd].nonblock = 0;
  g_fd[fd].wfd = -1;
  g_fd[fd].count = 0;
  g_fd[fd].gen++;
  g_nreg[fd] = 0;
}
static int s_close(int fd) {
  if (fd < 0 || fd >= MAXFD) return close(fd);
  /* The table entry and both host closes (fd, and the wake pipe's wfd inside fd_forget_locked)
   * change under one lock hold, so no virtual op sees the entry half-retired. */
  pthread_mutex_lock(&g_fdmx);
  fd_forget_locked(fd);
  const int r = close(fd);
  const int saved = errno;
  pthread_mutex_unlock(&g_fdmx);
  errno = saved;
  return r;
}
/* A virtual descriptor must not gain a second name: the alias would bypass the virtual
 * O_NONBLOCK and the epoll/timer bookkeeping. */
static int s_dup(int fd) {
  pthread_mutex_lock(&g_fdmx);
  if (fd >= 0 && fd < MAXFD && g_fd[fd].kind != K_NONE) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EINVAL;
    return -1;
  }
  const int r = dup(fd);
  pthread_mutex_unlock(&g_fdmx);
  return r;
}
static int s_dup2(int oldfd, int newfd) {
  if (oldfd == newfd) { /* Linux: an open fd names itself; a closed one is EBADF */
    if (oldfd >= 0 && oldfd < MAXFD) {
      pthread_mutex_lock(&g_fdmx);
      const int is_virtual = g_fd[oldfd].kind != K_NONE;
      pthread_mutex_unlock(&g_fdmx);
      if (is_virtual) return oldfd;
    }
    return fcntl(oldfd, F_GETFD) < 0 ? -1 : oldfd;
  }
  pthread_mutex_lock(&g_fdmx);
  if (oldfd >= 0 && oldfd < MAXFD && g_fd[oldfd].kind != K_NONE) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EINVAL;
    return -1;
  }
  const int r = dup2(oldfd, newfd);
  const int saved = errno;
  /* on success newfd now names a different host object: forget what it was */
  if (r >= 0 && newfd >= 0 && newfd < MAXFD) fd_forget_locked(newfd);
  pthread_mutex_unlock(&g_fdmx);
  errno = saved;
  return r;
}

/* epoll on kqueue. struct epoll_event is packed on x86-64: u32 events + u64 data. */
struct __attribute__((packed)) linux_epoll_event { uint32_t events; uint64_t data; };
static int s_epoll_create1(int flags) {
  /* g_fdmx spans kqueue allocation and publication (see s_eventfd). */
  pthread_mutex_lock(&g_fdmx);
  const int kq = kqueue();
  if (kq < 0) {
    const int saved = errno;
    pthread_mutex_unlock(&g_fdmx);
    errno = saved;
    return -1;
  }
  if (flags & 0x80000) fcntl(kq, F_SETFD, FD_CLOEXEC);
  if (kq >= MAXFD) {
    close(kq);
    pthread_mutex_unlock(&g_fdmx);
    errno = EMFILE;
    return -1;
  }
  const uint32_t gen = g_fd[kq].gen + 1; /* unique generation: stale registrations never match */
  g_fd[kq] = (fdinfo){K_EPOLL, 0, 0, gen, -1, 0};
  pthread_mutex_unlock(&g_fdmx);
  return kq;
}
static int s_epoll_create(int size) { (void)size; return s_epoll_create1(0); }
/* Registrations per watched fd (g_reg[fd]), so listen() can redo them: on FreeBSD 11 (the
 * PS5) a read filter attached before listen() never reports incoming connections, and asio
 * registers its acceptor socket before listening. An entry belongs to one epoll instance
 * (ep, ep_gen); when that epoll fd closes, its entries go stale and are dropped lazily. */
static int reg_live(const epreg* r) {
  return r->ep >= 0 && r->ep < MAXFD && g_fd[r->ep].kind == K_EPOLL && g_fd[r->ep].gen == r->ep_gen;
}
/* g_fdmx must be held */
static void reg_compact(int fd) {
  int k = 0;
  for (int i = 0; i < g_nreg[fd]; ++i)
    if (reg_live(&g_reg[fd][i])) g_reg[fd][k++] = g_reg[fd][i];
  g_nreg[fd] = (uint8_t)k;
}
/* g_fdmx must be held */
static void reg_remove(int fd, int slot) { g_reg[fd][slot] = g_reg[fd][--g_nreg[fd]]; }
/* g_fdmx must be held: delete both filters of fd from the kqueue ep (either may be absent). */
static void kev_delete_both(int ep, int fd) {
  struct kevent del;
  EV_SET(&del, fd, EVFILT_READ, EV_DELETE, 0, 0, 0);
  kevent(ep, &del, 1, 0, 0, 0);
  EV_SET(&del, fd, EVFILT_WRITE, EV_DELETE, 0, 0, 0);
  kevent(ep, &del, 1, 0, 0, 0);
}
/* The kevent changes for one epoll event mask (ev needs room for 2); returns how many. */
static int kev_build(struct kevent* ev, int fd, uint32_t want, uint64_t data) {
  int n = 0;
  const u_short fl = EV_ADD | ((want & (1u << 31)) ? EV_CLEAR : 0) | ((want & (1u << 30)) ? EV_ONESHOT : 0);
  void* ud = (void*)(uintptr_t)data;
  if (want & (0x1 | 0x2 | 0x2000)) EV_SET(&ev[n++], fd, EVFILT_READ, fl, 0, 0, ud);
  if (want & 0x4) EV_SET(&ev[n++], fd, EVFILT_WRITE, fl, 0, 0, ud);
  if (!n) EV_SET(&ev[n++], fd, EVFILT_READ, fl | EV_DISABLE, 0, 0, ud); /* only HUP/ERR wanted */
  return n;
}
/* epoll_ctl on the kqueue behind ep. g_fdmx must be held: the registration table and the
 * kqueue change together. Linux errors: ADD of a registered fd is EEXIST; MOD or DEL of an
 * unregistered fd is ENOENT. A failed ADD leaves nothing behind; a failed MOD restores the old
 * registration (or drops the entry if even that fails). */
static int epoll_ctl_locked(int ep, uint32_t ep_gen, int op, int fd, const struct linux_epoll_event* e) {
  if (ep < 0 || ep >= MAXFD || g_fd[ep].kind != K_EPOLL || g_fd[ep].gen != ep_gen) { errno = EBADF; return -1; }
  if (fd < 0 || fd >= MAXFD) { errno = EBADF; return -1; }
  if (op != 2 && !e) { errno = EFAULT; return -1; }
  if (op != 1 && op != 2 && op != 3) { errno = EINVAL; return -1; }
  reg_compact(fd);
  int slot = -1;
  for (int i = 0; i < g_nreg[fd]; ++i)
    if (g_reg[fd][i].ep == ep && g_reg[fd][i].ep_gen == ep_gen) { slot = i; break; }
  const int had_old = slot >= 0 && slot < g_nreg[fd];
  const epreg old = had_old ? g_reg[fd][slot] : (epreg){0};
  if (op == 1 && had_old) { errno = EEXIST; return -1; }
  if (op != 1 && !had_old) { errno = ENOENT; return -1; }
  if (op == 2) { /* DEL */
    kev_delete_both(ep, fd);
    reg_remove(fd, slot);
    return 0;
  }
  if (slot < 0 && g_nreg[fd] >= MAXREG) { errno = ENOMEM; return -1; } /* refuse before touching kqueue */
  if (op == 3) kev_delete_both(ep, fd); /* MOD: remove what was there first */
  struct kevent ev[2];
  const int n = kev_build(ev, fd, e->events, e->data);
  if (kevent(ep, ev, n, 0, 0, 0) < 0) {
    const int orig_err = errno;
    kev_delete_both(ep, fd); /* undo a partial multi-filter add */
    if (op == 3) { /* put the old registration back, else drop the entry */
      struct kevent rv[2];
      const int rn = kev_build(rv, fd, old.events, old.data);
      if (kevent(ep, rv, rn, 0, 0, 0) < 0) {
        const int restore_err = errno;
        kev_delete_both(ep, fd);
        slx_log("epoll MOD fd %d: restoring the old registration failed (errno %d), entry dropped", fd, restore_err);
        reg_remove(fd, slot);
      }
    }
    errno = orig_err;
    return -1;
  }
  if (slot < 0) slot = g_nreg[fd]++;
  g_reg[fd][slot] = (epreg){ep, ep_gen, e->events, e->data};
  return 0;
}
static int s_listen(int fd, int backlog) {
  const int r = listen(fd, backlog);
  if (r || fd < 0 || fd >= MAXFD) return r;
  /* snapshot first: a failing MOD removes its entry, which would shift the live table */
  epreg regs[MAXREG];
  pthread_mutex_lock(&g_fdmx);
  reg_compact(fd);
  const int n = g_nreg[fd];
  memcpy(regs, g_reg[fd], sizeof regs);
  for (int i = 0; i < n; ++i) { /* re-attach now that the socket is listening */
    struct linux_epoll_event ev = {regs[i].events, regs[i].data};
    if (epoll_ctl_locked(regs[i].ep, regs[i].ep_gen, 3 /* MOD */, fd, &ev) < 0)
      slx_log("listen replay epoll_ctl(ep=%d, fd=%d) failed: errno %d", regs[i].ep, fd, errno);
  }
  pthread_mutex_unlock(&g_fdmx);
  return r;
}
static int s_epoll_ctl(int ep, int op, int fd, struct linux_epoll_event* e) {
  if (ep < 0 || ep >= MAXFD) { errno = EBADF; return -1; }
  pthread_mutex_lock(&g_fdmx);
  if (g_fd[ep].kind != K_EPOLL) {
    pthread_mutex_unlock(&g_fdmx);
    errno = EBADF;
    return -1;
  }
  const int r = epoll_ctl_locked(ep, g_fd[ep].gen, op, fd, e);
  pthread_mutex_unlock(&g_fdmx);
  return r;
}
static int s_epoll_wait(int ep, struct linux_epoll_event* out, int max, int timeout) {
  struct kevent ev[64];
  uintptr_t idents[64]; /* parallel to out[]: the fd each out[] entry belongs to */
  if (max > 64) max = 64;
  struct timespec ts, *tp = 0;
  if (timeout >= 0) ts.tv_sec = timeout / 1000, ts.tv_nsec = (timeout % 1000) * 1000000l, tp = &ts;
  const int r = kevent(ep, 0, 0, ev, max, tp);
  if (r <= 0) return r;
  int k = 0;
  for (int i = 0; i < r; ++i) {
    uint32_t e = ev[i].filter == EVFILT_READ ? 0x1 : ev[i].filter == EVFILT_WRITE ? 0x4 : 0;
    if (ev[i].flags & EV_EOF) e |= 0x10 | (ev[i].filter == EVFILT_READ ? 0x2000 : 0);
    if (ev[i].flags & EV_ERROR) e |= 0x8;
    const uint64_t d = (uint64_t)(uintptr_t)ev[i].udata;
    const uintptr_t id = ev[i].ident;
    int j = 0; /* merge read+write for the same fd */
    for (; j < k; ++j)
      if (idents[j] == id) break;
    if (j < k) out[j].events |= e;
    else out[k].events = e, out[k].data = d, idents[k] = id, ++k;
  }
  return k;
}
static int s_poll(struct pollfd* p, nfds_t n, int t) {
  for (nfds_t i = 0; i < n; ++i) p[i].events = pollev_to_host(p[i].events);
  const int r = poll(p, n, t);
  for (nfds_t i = 0; i < n; ++i) p[i].events = pollev_to_linux(p[i].events), p[i].revents = pollev_to_linux(p[i].revents);
  return r;
}

/* ================================================================== signals */
static const int8_t k_sig_l2h[32] = {0, SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGKILL,
                                     SIGUSR1, SIGSEGV, SIGUSR2, SIGPIPE, SIGALRM, SIGTERM, 0 /*STKFLT*/, SIGCHLD,
                                     SIGCONT, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGXCPU, SIGXFSZ,
                                     SIGVTALRM, SIGPROF, SIGWINCH, SIGIO, 0 /*PWR*/, SIGSYS};
static int sig_to_host(int s) { return s > 0 && s < 32 ? k_sig_l2h[s] : (s >= 34 && s <= 64 ? SIGRTMIN + (s - 34) : 0); }
static int sig_to_linux(int h) {
  for (int s = 1; s < 32; ++s)
    if (k_sig_l2h[s] == h) return s;
  if (h >= SIGRTMIN && h <= SIGRTMAX) return 34 + (h - SIGRTMIN);
  return h;
}
static void set_to_host(const uint64_t* l, sigset_t* h) {
  sigemptyset(h);
  for (int s = 1; s < 64; ++s)
    if (l[0] & (1ull << (s - 1))) {
      const int hs = sig_to_host(s);
      if (hs) sigaddset(h, hs);
    }
}
static void set_to_linux(const sigset_t* h, uint64_t* l) {
  memset(l, 0, 128);
  for (int hs = 1; hs < 128; ++hs)
    if (sigismember(h, hs) == 1) {
      const int s = sig_to_linux(hs);
      if (s > 0 && s < 65) l[0] |= 1ull << (s - 1);
    }
}
static int s_sigemptyset(uint64_t* s) { memset(s, 0, 128); return 0; }
static int s_sigfillset(uint64_t* s) { memset(s, 0xff, 128); return 0; }
static int s_pthread_sigmask(int how, const uint64_t* set, uint64_t* old) {
  sigset_t hs, ho;
  if (set) set_to_host(set, &hs);
  const int hhow = how == 0 ? SIG_BLOCK : how == 1 ? SIG_UNBLOCK : SIG_SETMASK;
  const int r = pthread_sigmask(hhow, set ? &hs : 0, &ho);
  if (!r && old) set_to_linux(&ho, old);
  return r;
}

/* Guest TCBs known to the host, to tell from %fs whether a signal hit guest code. */
struct linux_sigaction { void* handler; uint64_t mask[16]; int flags; void* restorer; };
_Static_assert(sizeof(uintptr_t) == 8, "64-bit uintptr required");
#define DISP_SIGINFO_BIT ((uintptr_t)1u << 63)
static _Atomic uintptr_t g_guest_disp[NSIG];
/* Serializes s_sigaction() registration updates; host_signal() stays
 * lock-free and reads g_guest_disp[hs] atomically. */
static pthread_mutex_t g_sigact_mx = PTHREAD_MUTEX_INITIALIZER;
static void host_signal(int hs, siginfo_t* si, void* uc) {
  (void)uc;
  slx_tcb* t = slx_tcb_from_fsbase(slx_raw_get_fs());
  if (t) { /* interrupted in guest code: get the host TCB back first (sigreturn restores %fs) */
    const uint64_t hb = t->host_fs;
    __asm__ volatile("syscall" ::"a"(165), "D"(129), "S"(&hb) : "rcx", "r11", "memory");
  } else {
    t = slx_cur();
  }
  if (!t) {
    /* Host-only thread without a registered guest TCB. Never allocate here:
     * aligned_alloc and TCB registration are not async-signal-safe. Non-fatal
     * signals simply return; fatal faults fall back to default handling. */
    if (hs != SIGSEGV && hs != SIGBUS && hs != SIGILL && hs != SIGFPE &&
        hs != SIGABRT && hs != SIGTRAP && hs != SIGSYS)
      return;
    signal(hs, SIG_DFL);
    raise(hs);
    return;
  }
  const int ls = sig_to_linux(hs);
  const uintptr_t disp = (hs > 0 && hs < NSIG)
                             ? atomic_load_explicit(&g_guest_disp[hs], memory_order_acquire)
                             : 0;
  void* h = (void*)(disp & ~DISP_SIGINFO_BIT);
  if (!h) return;
  if (disp & DISP_SIGINFO_BIT) {
    uint8_t lsi[128];
    memset(lsi, 0, sizeof lsi);
    ((int*)lsi)[0] = ls;
    ((int*)lsi)[1] = si ? slx_errno_to_linux(si->si_errno) : 0;
    ((int*)lsi)[2] = si ? si->si_code : 0;
    if (si) memcpy(lsi + 16, &si->si_addr, 8); /* union: si_addr / si_pid */
    uint8_t luc[1024]; /* per-invocation zeroed Linux ucontext: no register state offered */
    memset(luc, 0, sizeof luc);
    slx_call_guest(h, t, (uint64_t)ls, (uint64_t)(uintptr_t)lsi, (uint64_t)(uintptr_t)luc, 0);
  } else {
    slx_call_guest(h, t, (uint64_t)ls, 0, 0, 0);
  }
}
static int s_sigaction(int ls, const struct linux_sigaction* a, struct linux_sigaction* o) {
  const int hs = sig_to_host(ls);
  if (!hs || hs < 0 || hs >= NSIG) {
    if (o) memset(o, 0, sizeof *o);
    return 0; /* STKFLT / PWR have no FreeBSD equivalent */
  }
  /* Block async signals around the registration lock so a guest signal
   * handler calling signal()/sigaction() cannot self-deadlock on it. Keep the
   * synchronous fault signals unblocked for crash reporting. */
  sigset_t bset, old_mask;
  (void)sigfillset(&bset);
  (void)sigdelset(&bset, SIGSEGV);
  (void)sigdelset(&bset, SIGBUS);
  (void)sigdelset(&bset, SIGILL);
  (void)sigdelset(&bset, SIGFPE);
  (void)sigdelset(&bset, SIGABRT);
  (void)sigdelset(&bset, SIGTRAP);
  const int masked = (pthread_sigmask(SIG_BLOCK, &bset, &old_mask) == 0);
  struct sigaction ha, ho;
  pthread_mutex_lock(&g_sigact_mx);
  if (sigaction(hs, 0, &ho) != 0) {
    const int saved = errno;
    pthread_mutex_unlock(&g_sigact_mx);
    if (masked) (void)pthread_sigmask(SIG_SETMASK, &old_mask, 0);
    errno = saved;
    return -1;
  }
  const uintptr_t old_disp = atomic_load_explicit(&g_guest_disp[hs], memory_order_acquire);
  if (o) {
    memset(o, 0, sizeof *o);
    o->handler = ho.sa_handler == SIG_DFL || ho.sa_handler == SIG_IGN
                     ? (void*)ho.sa_handler
                     : (void*)(old_disp & ~DISP_SIGINFO_BIT);
    o->flags = 0;
    if (old_disp & DISP_SIGINFO_BIT) o->flags |= 4; /* Linux SA_SIGINFO */
    if (ho.sa_flags & SA_RESTART) o->flags |= 0x10000000;
    if (ho.sa_flags & SA_ONSTACK) o->flags |= 0x08000000;
    if (ho.sa_flags & SA_RESETHAND) o->flags |= 0x80000000u;
    if (ho.sa_flags & SA_NOCLDSTOP) o->flags |= 1;
  }
  if (!a) {
    pthread_mutex_unlock(&g_sigact_mx);
    if (masked) (void)pthread_sigmask(SIG_SETMASK, &old_mask, 0);
    return 0;
  }
  const uintptr_t hf = (uintptr_t)a->handler;
  if (hf & DISP_SIGINFO_BIT) {
    pthread_mutex_unlock(&g_sigact_mx);
    if (masked) (void)pthread_sigmask(SIG_SETMASK, &old_mask, 0);
    errno = EINVAL;
    return -1;
  }
  memset(&ha, 0, sizeof ha);
  set_to_host(a->mask, &ha.sa_mask);
  int f = 0;
  if (a->flags & 0x10000000) f |= SA_RESTART;
  if (a->flags & 0x08000000) f |= SA_ONSTACK;
  if (a->flags & 0x40000000) f |= SA_NODEFER;
  if (a->flags & 0x80000000u) f |= SA_RESETHAND;
  if (a->flags & 1) f |= SA_NOCLDSTOP;
  if (a->handler == (void*)0 || a->handler == (void*)1) {
    ha.sa_handler = a->handler ? SIG_IGN : SIG_DFL;
    atomic_store_explicit(&g_guest_disp[hs], 0, memory_order_release);
  } else {
    const int is_siginfo = (a->flags & 4) != 0;
    const uintptr_t v = (hf & ~DISP_SIGINFO_BIT) | (is_siginfo ? DISP_SIGINFO_BIT : 0);
    atomic_store_explicit(&g_guest_disp[hs], v, memory_order_release);
    ha.sa_sigaction = host_signal;
    f |= SA_SIGINFO;
  }
  ha.sa_flags = f;
  if (slx_verbose) slx_log("sigaction(%d -> host %d) handler %p flags %x", ls, hs, a->handler, a->flags);
  const int rc = sigaction(hs, &ha, 0);
  if (rc != 0) {
    /* Transactional: restore the previous guest dispatch entry on failure. */
    const int saved = errno;
    atomic_store_explicit(&g_guest_disp[hs], old_disp, memory_order_release);
    pthread_mutex_unlock(&g_sigact_mx);
    if (masked) (void)pthread_sigmask(SIG_SETMASK, &old_mask, 0);
    errno = saved;
    return -1;
  }
  pthread_mutex_unlock(&g_sigact_mx);
  if (masked) (void)pthread_sigmask(SIG_SETMASK, &old_mask, 0);
  return rc;
}
static void* s_signal(int ls, void* h) {
  struct linux_sigaction a, o;
  memset(&a, 0, sizeof a);
  a.handler = h;
  a.flags = 0x10000000; /* SA_RESTART, like glibc's signal() */
  if (s_sigaction(ls, &a, &o)) return (void*)-1;
  return o.handler;
}
struct linux_stack { void* ss_sp; int ss_flags; size_t ss_size; };
static int s_sigaltstack(const struct linux_stack* n, struct linux_stack* o) {
  stack_t hn, ho;
  if (n) hn.ss_sp = n->ss_sp, hn.ss_size = n->ss_size, hn.ss_flags = (n->ss_flags & 2) ? SS_DISABLE : 0;
  const int r = sigaltstack(n ? &hn : 0, &ho);
  if (!r && o) o->ss_sp = ho.ss_sp, o->ss_size = ho.ss_size, o->ss_flags = (ho.ss_flags & SS_DISABLE ? 2 : 0) | (ho.ss_flags & SS_ONSTACK ? 1 : 0);
  return r;
}
static int s_raise(int s) { return raise(sig_to_host(s)); }
static int s_kill(pid_t p, int s) { return kill(p, s ? sig_to_host(s) : 0); }
static char* s_strsignal(int s) { return strsignal(sig_to_host(s)); }

/* ================================================================== process */
static pid_t s_fork(void) { slx_log("fork: declined"); errno = ENOSYS; return -1; }
static int s_posix_spawn(pid_t* p, const char* path, const void* fa, const void* at, char* const argv[], char* const envp[]) {
  (void)p, (void)fa, (void)at, (void)argv, (void)envp;
  slx_log("posix_spawn(%s): declined", path);
  return ENOSYS;
}
static pid_t s_waitpid(pid_t p, int* st, int o) { (void)p, (void)st, (void)o; errno = ECHILD; return -1; }
static int s_shmget(int k, size_t n, int f) { (void)k, (void)n, (void)f; slx_log("shmget: declined"); errno = ENOSYS; return -1; }
static void* s_shmat(int id, const void* a, int f) { (void)id, (void)a, (void)f; errno = EINVAL; return (void*)-1; }
static int s_shmdt(const void* a) { (void)a; errno = EINVAL; return -1; }
static int s_prctl(int opt, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5) {
  (void)a3, (void)a4, (void)a5;
  switch (opt) {
    case 15: pthread_set_name_np(pthread_self(), (const char*)a2); return 0; /* PR_SET_NAME */
    case 16: if (a2) ((char*)a2)[0] = 0; return 0;                          /* PR_GET_NAME */
    case 1: case 4: case 0x59616d61: case 38: return 0; /* PDEATHSIG, SET_DUMPABLE, SET_PTRACER, NO_NEW_PRIVS */
    case 3: return 1;                                   /* GET_DUMPABLE */
    case 0x53564d41: return 0;                          /* PR_SET_VMA (name a mapping): cosmetic */
    default:
      slx_log("prctl(%d) not supported", opt);
      errno = EINVAL;
      return -1;
  }
}
static long s_ptrace(int req, pid_t pid, void* addr, void* data) {
  slx_log("guest ptrace(request %d, pid %d, %p, %p): refused", req, pid, addr, data);
  errno = EPERM;
  return -1;
}
static int s_sched_getscheduler(pid_t p) {
  const int r = sched_getscheduler(p);
  return r == SCHED_FIFO ? 1 : r == SCHED_RR ? 2 : r < 0 ? r : 0;
}

/* getopt_long writes the guest's optarg/optind (our data symbols) */
static int s_getopt_long(int argc, char* const argv[], const char* opts, const struct option* lo, int* li) {
  int* gind = slx_data_symbol("optind");
  char** garg = slx_data_symbol("optarg");
  optind = *gind;
  const int r = getopt_long(argc, argv, opts, lo, li);
  *gind = optind;
  *garg = optarg;
  return r;
}

/* catalogs: none */
static void* s_catopen(const char* n, int f) { (void)n, (void)f; return (void*)-1; }
static char* s_catgets(void* c, int s, int m, const char* d) { (void)c, (void)s, (void)m; return (char*)d; }
static int s_catclose(void* c) { (void)c; return 0; }

/* ================================================================== table */
#define S(name) {#name, (void*)s_##name}
const slx_shim slx_shims_sys[] = {
    S(readlink), S(realpath), S(access), S(fopen), {"fopen64", (void*)s_fopen}, S(fwrite), S(open), S(openat), S(fcntl), {"fcntl64", (void*)s_fcntl}, S(stat), S(lstat), S(fstat), S(statvfs), S(fstatfs),
    S(readdir), S(unlinkat), S(fchmodat), S(utimensat), S(pathconf), S(copy_file_range), S(sendfile),
    S(mmap), S(madvise), S(msync), S(mlock), S(ioctl), S(tcgetattr), S(tcsetattr),
    S(socket), S(socketpair), S(bind), S(connect), S(accept), S(getsockname), S(getpeername), S(send), S(recv),
    S(sendto), S(recvfrom), S(sendmsg), S(recvmsg), S(setsockopt), S(getsockopt), S(getaddrinfo),
    S(freeaddrinfo), S(gai_strerror), S(getnameinfo), S(gethostbyname), S(inet_ntop), S(inet_pton),
    S(getifaddrs), S(freeifaddrs), S(poll),
    S(eventfd), S(timerfd_create), S(timerfd_settime), S(read), S(write), S(close), S(dup), S(dup2),
    S(epoll_create), S(epoll_create1), S(epoll_ctl), S(epoll_wait), S(listen),
    S(sigemptyset), S(sigfillset), S(pthread_sigmask), S(sigaction), S(signal), S(sigaltstack), S(raise),
    S(kill), S(strsignal),
    S(fork), S(posix_spawn), {"posix_spawnp", (void*)s_posix_spawn}, S(waitpid), S(shmget), S(shmat), S(shmdt),
    S(prctl), S(ptrace), S(sched_getscheduler), S(getopt_long), S(catopen), S(catgets), S(catclose),
};
const size_t slx_shims_sys_count = sizeof slx_shims_sys / sizeof slx_shims_sys[0];
