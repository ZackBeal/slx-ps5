// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* slx shims: what each imported glibc symbol becomes on the host.
 *
 *  1. explicit shims (this file): anything whose ABI differs from FreeBSD/PS5
 *     (constants, struct layouts, callbacks into guest code, process start/exit)
 *  2. passthrough: names on the allowlist whose ABI is identical on x86-64
 *     (pure value arguments, no callbacks) go straight to the host libc
 *  3. everything else: "unimplemented" (named on first use) until reviewed
 *
 * A host function must never call a guest function pointer directly: guest code
 * expects its own TCB in %fs. Use slx_call_guest().
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if __has_include(<strings.h>)
#include <strings.h> /* glibc: bcmp is declared here, not in string.h */
#endif
#include <time.h>
#include <unistd.h>

#include <ctype.h>
#include <dirent.h>
#include <locale.h>
#include <math.h>
#include <net/if.h>
#include <sched.h>
#include <semaphore.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <wchar.h>
#include <wctype.h>
#if __has_include(<xlocale.h>)
#include <xlocale.h> /* FreeBSD/PS5; glibc declares the *_l functions in locale.h */
#endif
#include "slx.h"
#include "shims.h"
#include "trace_session.h"

const uint64_t* slx_auxv;

/* ------------------------------------------------------------------ errno */
#ifndef ENOATTR
# define ENOATTR ENODATA /* Linux glibc has no ENOATTR; ENODATA is the closest. */
#endif
static const int16_t k_errno_pairs[][2] = { /* {linux, host} where they differ */
    {11, EAGAIN},       {35, EDEADLK},      {36, ENAMETOOLONG}, {37, ENOLCK},
    {38, ENOSYS},       {39, ENOTEMPTY},    {40, ELOOP},        {42, ENOMSG},
    {43, EIDRM},        {61, ENOATTR},      {62, ETIMEDOUT},    {71, EPROTO},
    {74, EBADMSG},      {75, EOVERFLOW},    {84, EILSEQ},       {88, ENOTSOCK},
    {89, EDESTADDRREQ}, {90, EMSGSIZE},     {91, EPROTOTYPE},   {92, ENOPROTOOPT},
    {93, EPROTONOSUPPORT}, {94, ESOCKTNOSUPPORT}, {95, EOPNOTSUPP}, {96, EPFNOSUPPORT},
    {97, EAFNOSUPPORT}, {98, EADDRINUSE},   {99, EADDRNOTAVAIL}, {100, ENETDOWN},
    {101, ENETUNREACH}, {102, ENETRESET},   {103, ECONNABORTED}, {104, ECONNRESET},
    {105, ENOBUFS},     {106, EISCONN},     {107, ENOTCONN},    {108, ESHUTDOWN},
    {109, ETOOMANYREFS}, {110, ETIMEDOUT},  {111, ECONNREFUSED}, {112, EHOSTDOWN},
    {113, EHOSTUNREACH}, {114, EALREADY},   {115, EINPROGRESS}, {116, ESTALE},
    {122, EDQUOT},      {125, ECANCELED},   {130, EOWNERDEAD},  {131, ENOTRECOVERABLE},
};
int slx_errno_to_host(int e) {
  if (e <= 34 && e != 11) return e;
  for (size_t i = 0; i < sizeof k_errno_pairs / sizeof k_errno_pairs[0]; ++i)
    if (k_errno_pairs[i][0] == e) return k_errno_pairs[i][1];
  return e;
}
int slx_errno_to_linux(int e) {
  if (e <= 34 && e != 11 && e != EAGAIN) return e;
  for (size_t i = 0; i < sizeof k_errno_pairs / sizeof k_errno_pairs[0]; ++i)
    if (k_errno_pairs[i][1] == e && k_errno_pairs[i][0] != 62) return k_errno_pairs[i][0];
  return e == 11 ? 35 : e; /* FreeBSD 11 is EDEADLK */
}

/* ------------------------------------------------------------------ data symbols */
static FILE* g_stdin;
static FILE* g_stdout;
static FILE* g_stderr;
static char* g_optarg;
static int g_optind = 1;
static int g_daylight;
extern char** environ;

void* slx_data_symbol(const char* n) {
  if (!n) return 0;
  /* Defer stdio deref to the matching branch: the host libc FILE* globals are
   * dynamically resolved and we don't want to touch them until actually needed. */
  if (slx_streq(n, "stdin"))    { if (!g_stdin)  g_stdin  = stdin;  return &g_stdin; }
  if (slx_streq(n, "stdout"))   { if (!g_stdout) g_stdout = stdout; return &g_stdout; }
  if (slx_streq(n, "stderr"))   { if (!g_stderr) g_stderr = stderr; return &g_stderr; }
  if (slx_streq(n, "environ"))  return &environ;
  if (slx_streq(n, "optarg"))   return &g_optarg;
  if (slx_streq(n, "optind"))   return &g_optind;
  if (slx_streq(n, "tzname"))   return tzname;
  if (slx_streq(n, "daylight")) return &g_daylight;
  return 0;
}

/* ------------------------------------------------------------------ process start/exit */
typedef struct { void* fn; void* arg; } atexit_ent;
/* Grows as needed: Soloist registers hundreds of static destructors, and OpenSSL
 * treats a failed atexit() as a failed library init (empty provider registry). */
static atexit_ent* g_atexit;
static int g_natexit, g_capatexit;
static pthread_mutex_t g_atexit_mx = PTHREAD_MUTEX_INITIALIZER;

static int s___cxa_atexit(void* fn, void* arg, void* dso) {
  (void)dso;
  pthread_mutex_lock(&g_atexit_mx);
  if (g_natexit == g_capatexit) {
    const int cap = g_capatexit ? g_capatexit * 2 : 1024;
    atexit_ent* n = realloc(g_atexit, (size_t)cap * sizeof *n);
    if (!n) { pthread_mutex_unlock(&g_atexit_mx); return -1; }
    g_atexit = n, g_capatexit = cap;
  }
  g_atexit[g_natexit++] = (atexit_ent){fn, arg};
  pthread_mutex_unlock(&g_atexit_mx);
  return 0;
}
static int s_atexit(void* fn) { return s___cxa_atexit(fn, 0, 0); }
static void s___cxa_finalize(void* dso) { (void)dso; }

/* Called only by s_exit(), which elects the single owner. */
static void run_exit_handlers(void) {
  slx_tcb* t = slx_cur();
  for (;;) {
    /* Pop under the lock, run the handler without it: a guest handler may call atexit(). */
    pthread_mutex_lock(&g_atexit_mx);
    if (g_natexit <= 0) {
      pthread_mutex_unlock(&g_atexit_mx);
      break;
    }
    const atexit_ent e = g_atexit[--g_natexit];
    pthread_mutex_unlock(&g_atexit_mx);
    slx_call_guest(e.fn, t, (uint64_t)(uintptr_t)e.arg, 0, 0, 0);
  }
  for (size_t i = g_img.fini_count; i-- > 0;)
    if (g_img.fini_array[i] && g_img.fini_array[i] != (void*)-1) slx_call_guest(g_img.fini_array[i], t, 0, 0, 0, 0);
}
/* Exit ownership: the first caller runs the atexit and fini handlers, then _exit()s. A second
 * call from the same thread (a handler calling exit) exits at once. A call from any other thread
 * parks until the owner ends the process. */
static pthread_mutex_t g_exit_mx = PTHREAD_MUTEX_INITIALIZER;
static int g_exit_started;
static pthread_t g_exit_owner;
static void s_exit(int code) {
  pthread_mutex_lock(&g_exit_mx);
  if (!g_exit_started) {
    g_exit_started = 1;
    g_exit_owner = pthread_self();
    pthread_mutex_unlock(&g_exit_mx);
    slx_log("guest exit(%d)", code);
    run_exit_handlers();
    /* After the handlers: a hung destructor must not delete slx.pid and blind sr-launch. */
    slx_on_clean_exit();
    fflush(0);
    _exit(code);
  }
  if (pthread_equal(g_exit_owner, pthread_self())) {
    pthread_mutex_unlock(&g_exit_mx);
    slx_on_clean_exit();
    fflush(0);
    _exit(code);
  }
  pthread_mutex_unlock(&g_exit_mx);
  for (;;) pause();
}
static void s__exit(int code) {
  slx_log("guest _exit(%d)", code);
  slx_on_clean_exit();
  _exit(code);
}
static void s_abort(void) {
  trace_session_crash(SIGABRT, 0, 0);
  slx_log("guest abort()");
  _exit(134);
}
static void s___stack_chk_fail(void) {
  trace_session_crash(SIGABRT, 0, 0);
  slx_log("guest stack protector tripped");
  _exit(134);
}

static int s___libc_start_main(void* main_fn, int argc, char** argv, void* init, void* fini, void* rtld_fini,
                               void* stack_end) {
  (void)init, (void)fini, (void)rtld_fini, (void)stack_end;
  slx_tcb* t = slx_cur();
  char** envp = argv + argc + 1;
  slx_log("__libc_start_main: argc %d, running %zu init functions", argc, g_img.init_count);
  if (g_img.init) slx_call_guest(g_img.init, t, (uint64_t)argc, (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp, 0);
  for (size_t i = 0; i < g_img.init_count; ++i)
    if (g_img.init_array[i] && g_img.init_array[i] != (void*)-1)
      slx_call_guest(g_img.init_array[i], t, (uint64_t)argc, (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp, 0);
  if (getenv("SLX_SSLDEBUG")) {
    void* md = slx_guest_sym("EVP_MD_fetch");
    int trace_started = slx_trace_to("/tmp/early.trace") == 0;
    if (md) slx_log("early EVP_MD_fetch(SHA256) -> %p", (void*)(uintptr_t)slx_call_guest(md, t, 0, (uint64_t)(uintptr_t)"SHA256", 0, 0));
    if (trace_started) slx_trace_to(0);
  }
  slx_log("calling guest main");
  const int rc = (int)slx_call_guest(main_fn, t, (uint64_t)argc, (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp, 0);
  s_exit(rc);
  return rc;
}

static unsigned long s_getauxval(unsigned long type) {
  for (const uint64_t* a = slx_auxv; a && a[0]; a += 2)
    if (a[0] == type) return a[1];
  errno = ENOENT;
  return 0;
}
static int* s___errno_location(void) { return &slx_cur()->guest_errno; }

/* ------------------------------------------------------------------ tables */
#define S(name) {#name, (void*)s_##name}
static const struct { const char* name; void* fn; } k_shims[] = {
    S(__libc_start_main), S(__cxa_atexit), S(atexit), S(__cxa_finalize), S(exit), S(_exit), S(abort),
    S(__stack_chk_fail), S(getauxval), S(__errno_location),
};

/* Same ABI on glibc and FreeBSD libc for x86-64: value arguments only, no
 * callbacks, no Linux-specific constants or struct layouts. */
/* Same ABI on glibc and FreeBSD libc for x86-64: value arguments only, no
 * callbacks, no Linux-specific constants or struct layouts. Direct references
 * (not dlsym): on the PS5 libc is linked statically. */
static const slx_shim k_passthrough[] = {
    {"memcpy", (void*)memcpy},
    {"memmove", (void*)memmove},
    {"memset", (void*)memset},
    {"memcmp", (void*)memcmp},
    {"memchr", (void*)memchr},
    {"memrchr", (void*)memrchr},
    {"bcmp", (void*)bcmp},
    {"strlen", (void*)strlen},
    {"strnlen", (void*)strnlen},
    {"strcmp", (void*)strcmp},
    {"strncmp", (void*)strncmp},
    {"strcpy", (void*)strcpy},
    {"strncpy", (void*)strncpy},
    {"strcat", (void*)strcat},
    {"strncat", (void*)strncat},
    {"strchr", (void*)strchr},
    {"strrchr", (void*)strrchr},
    {"strstr", (void*)strstr},
    {"strdup", (void*)strdup},
    {"strndup", (void*)strndup},
    {"strspn", (void*)strspn},
    {"strcspn", (void*)strcspn},
    {"strpbrk", (void*)strpbrk},
    {"strtok_r", (void*)strtok_r},
    {"strcasecmp", (void*)strcasecmp},
    {"strncasecmp", (void*)strncasecmp},
    {"stpcpy", (void*)stpcpy},
    {"wcslen", (void*)wcslen},
    {"wmemcpy", (void*)wmemcpy},
    {"wmemset", (void*)wmemset},
    {"wmemmove", (void*)wmemmove},
    {"wmemcmp", (void*)wmemcmp},
    {"wcscmp", (void*)wcscmp},
    {"wcsncmp", (void*)wcsncmp},
    {"malloc", (void*)malloc},
    {"free", (void*)free},
    {"calloc", (void*)calloc},
    {"realloc", (void*)realloc},
    {"posix_memalign", (void*)posix_memalign},
    {"aligned_alloc", (void*)aligned_alloc},
    {"strtol", (void*)strtol},
    {"strtoul", (void*)strtoul},
    {"strtoll", (void*)strtoll},
    {"strtoull", (void*)strtoull},
    {"strtod", (void*)strtod},
    {"strtof", (void*)strtof},
    {"strtold", (void*)strtold},
    {"atoi", (void*)atoi},
    {"atol", (void*)atol},
    {"atoll", (void*)atoll},
    {"atof", (void*)atof},
    {"tolower", (void*)tolower},
    {"toupper", (void*)toupper},
    {"isalpha", (void*)isalpha},
    {"isdigit", (void*)isdigit},
    {"isalnum", (void*)isalnum},
    {"isspace", (void*)isspace},
    {"isupper", (void*)isupper},
    {"islower", (void*)islower},
    {"isxdigit", (void*)isxdigit},
    {"isprint", (void*)isprint},
    {"ispunct", (void*)ispunct},
    {"iscntrl", (void*)iscntrl},
    {"isgraph", (void*)isgraph},
    {"towlower", (void*)towlower},
    {"towupper", (void*)towupper},
    {"time", (void*)time},
    {"gettimeofday", (void*)gettimeofday},
    {"nanosleep", (void*)nanosleep},
    {"usleep", (void*)usleep},
    {"sleep", (void*)sleep},
    {"gmtime_r", (void*)gmtime_r},
    {"localtime_r", (void*)localtime_r},
    {"gmtime", (void*)gmtime},
    {"localtime", (void*)localtime},
    {"mktime", (void*)mktime},
    {"timegm", (void*)timegm},
    {"strftime", (void*)strftime},
    {"difftime", (void*)difftime},
    {"tzset", (void*)tzset},
    {"sin", (void*)sin},
    {"cos", (void*)cos},
    {"tan", (void*)tan},
    {"asin", (void*)asin},
    {"acos", (void*)acos},
    {"atan", (void*)atan},
    {"atan2", (void*)atan2},
    {"sinh", (void*)sinh},
    {"cosh", (void*)cosh},
    {"tanh", (void*)tanh},
    {"exp", (void*)exp},
    {"exp2", (void*)exp2},
    {"expm1", (void*)expm1},
    {"log", (void*)log},
    {"log2", (void*)log2},
    {"log10", (void*)log10},
    {"log1p", (void*)log1p},
    {"pow", (void*)pow},
    {"sqrt", (void*)sqrt},
    {"cbrt", (void*)cbrt},
    {"fabs", (void*)fabs},
    {"floor", (void*)floor},
    {"ceil", (void*)ceil},
    {"round", (void*)round},
    {"lround", (void*)lround},
    {"llroundf", (void*)llroundf},
    {"llround", (void*)llround},
    {"trunc", (void*)trunc},
    {"fmod", (void*)fmod},
    {"frexp", (void*)frexp},
    {"ldexp", (void*)ldexp},
    {"modf", (void*)modf},
    {"hypot", (void*)hypot},
    {"nearbyint", (void*)nearbyint},
    {"rint", (void*)rint},
    {"lrint", (void*)lrint},
    {"llrint", (void*)llrint},
    {"fmax", (void*)fmax},
    {"fmin", (void*)fmin},
    {"copysign", (void*)copysign},
    {"nextafter", (void*)nextafter},
    {"scalbn", (void*)scalbn},
    {"erf", (void*)erf},
    {"erfc", (void*)erfc},
    {"tgamma", (void*)tgamma},
    {"lgamma", (void*)lgamma},
    {"remainder", (void*)remainder},
    {"fma", (void*)fma},
    {"ilogb", (void*)ilogb},
    {"logb", (void*)logb},
    {"sinf", (void*)sinf},
    {"cosf", (void*)cosf},
    {"tanf", (void*)tanf},
    {"asinf", (void*)asinf},
    {"acosf", (void*)acosf},
    {"atanf", (void*)atanf},
    {"atan2f", (void*)atan2f},
    {"expf", (void*)expf},
    {"exp2f", (void*)exp2f},
    {"logf", (void*)logf},
    {"log2f", (void*)log2f},
    {"log10f", (void*)log10f},
    {"powf", (void*)powf},
    {"sqrtf", (void*)sqrtf},
    {"cbrtf", (void*)cbrtf},
    {"fabsf", (void*)fabsf},
    {"floorf", (void*)floorf},
    {"ceilf", (void*)ceilf},
    {"roundf", (void*)roundf},
    {"lroundf", (void*)lroundf},
    {"truncf", (void*)truncf},
    {"fmodf", (void*)fmodf},
    {"frexpf", (void*)frexpf},
    {"ldexpf", (void*)ldexpf},
    {"modff", (void*)modff},
    {"hypotf", (void*)hypotf},
    {"rintf", (void*)rintf},
    {"lrintf", (void*)lrintf},
    {"fmaxf", (void*)fmaxf},
    {"fminf", (void*)fminf},
    {"copysignf", (void*)copysignf},
    {"nan", (void*)nan},
    {"sincos", (void*)sincos},
    {"sincosf", (void*)sincosf},
    {"pthread_self", (void*)pthread_self},
    {"pthread_equal", (void*)pthread_equal},
    /* pthread mutex/cond/rwlock operations are NOT passthroughs: the
     * shims_core entries own them (shadow_sync host objects when
     * SLX_SHADOW_SYNC is set, in-place host objects otherwise). */
    {"pthread_getspecific", (void*)pthread_getspecific},
    {"pthread_setspecific", (void*)pthread_setspecific},
    {"sched_yield", (void*)sched_yield},
    {"getpid", (void*)getpid},
    {"getppid", (void*)getppid},
    {"getuid", (void*)getuid},
    {"geteuid", (void*)geteuid},
    {"getgid", (void*)getgid},
    {"getegid", (void*)getegid},
    {"getpagesize", (void*)getpagesize},
    {"rand", (void*)rand},
    {"srand", (void*)srand},
    {"random", (void*)random},
    {"srandom", (void*)srandom},
    {"pwrite", (void*)pwrite},
    {"lseek", (void*)lseek},
    {"unlink", (void*)unlink},
    {"rmdir", (void*)rmdir},
    {"rename", (void*)rename},
    {"chdir", (void*)chdir},
    {"getcwd", (void*)getcwd},
    {"isatty", (void*)isatty},
    {"fsync", (void*)fsync},
    {"fdatasync", (void*)fdatasync},
    {"ftruncate", (void*)ftruncate},
    {"mkdir", (void*)mkdir},
    {"symlink", (void*)symlink},
    {"chmod", (void*)chmod},
    {"fchmod", (void*)fchmod},
    {"umask", (void*)umask},
    {"snprintf", (void*)snprintf},
    {"vsnprintf", (void*)vsnprintf},
    {"sprintf", (void*)sprintf},
    {"vsprintf", (void*)vsprintf},
    {"vasprintf", (void*)vasprintf},
    {"fprintf", (void*)fprintf},
    {"vfprintf", (void*)vfprintf},
    {"fputs", (void*)fputs},
    {"fputc", (void*)fputc},
    {"fwrite", (void*)fwrite},
    {"fflush", (void*)fflush},
    {"fclose", (void*)fclose},
    {"fopen", (void*)fopen},
    {"fread", (void*)fread},
    {"fgets", (void*)fgets},
    {"feof", (void*)feof},
    {"ferror", (void*)ferror},
    {"fileno", (void*)fileno},
    {"ungetc", (void*)ungetc},
    {"getc", (void*)getc},
    {"setvbuf", (void*)setvbuf},
    {"setbuf", (void*)setbuf},
    {"perror", (void*)perror},
    {"ftell", (void*)ftell},
    {"fseek", (void*)fseek},
    {"ftello", (void*)ftello},
    {"fseeko", (void*)fseeko},
    {"fdopen", (void*)fdopen},
    {"puts", (void*)puts},
    {"putchar", (void*)putchar},
    {"remove", (void*)remove},
    {"strtok", (void*)strtok},
    {"getenv", (void*)getenv},
    {"setenv", (void*)setenv},
    {"unsetenv", (void*)unsetenv},
    {"localeconv", (void*)localeconv},
    {"wcstod", (void*)wcstod},
    {"wcstof", (void*)wcstof},
    {"wcstold", (void*)wcstold},
    {"wcstol", (void*)wcstol},
    {"wcstoll", (void*)wcstoll},
    {"wcstoul", (void*)wcstoul},
    {"wcstoull", (void*)wcstoull},
    {"wmemchr", (void*)wmemchr},
    {"wctob", (void*)wctob},
    {"btowc", (void*)btowc},
    {"swprintf", (void*)swprintf},
    {"mbtowc", (void*)mbtowc},
    {"gethostname", (void*)gethostname},
    {"getpriority", (void*)getpriority},
    {"listen", (void*)listen},
    {"shutdown", (void*)shutdown},
    {"select", (void*)select},
    {"readv", (void*)readv},
    {"writev", (void*)writev},
    {"pipe", (void*)pipe},
    {"link", (void*)link},
    {"truncate", (void*)truncate},
    {"setsid", (void*)setsid},
    {"pause", (void*)pause},
    {"flock", (void*)flock},
    {"getdtablesize", (void*)getdtablesize},
    {"gethostid", (void*)gethostid},
    {"if_nametoindex", (void*)if_nametoindex},
    {"if_indextoname", (void*)if_indextoname},
    {"munmap", (void*)munmap},
    {"mprotect", (void*)mprotect},
    {"closedir", (void*)closedir},
    {"opendir", (void*)opendir},
    {"fdopendir", (void*)fdopendir},
    {"dirfd", (void*)dirfd},
    {"strptime", (void*)strptime},
    {"getwc", (void*)getwc},
    {"ungetwc", (void*)ungetwc},
    {"fputwc", (void*)fputwc},
    {"sched_getparam", (void*)sched_getparam},
    {"pread", (void*)pread},
    {"pthread_detach", (void*)pthread_detach},
    {"pthread_join", (void*)pthread_join},
    {"sem_destroy", (void*)sem_destroy},
    {"sem_post", (void*)sem_post},
    {"sem_wait", (void*)sem_wait},
    {"sem_timedwait", (void*)sem_timedwait}
};

/* glibc names for the same host function */
static const char* const k_alias[][2] = {
    {"fopen64", "fopen"}, {"fseeko64", "fseeko"}, {"ftello64", "ftello"}, {"pread64", "pread"},
    {"fcntl64", "fcntl"},
};

void* slx_find_impl(const char* name) {
  if (!name) return 0;
  for (size_t i = 0; i < sizeof k_shims / sizeof k_shims[0]; ++i)
    if (slx_streq(k_shims[i].name, name)) return k_shims[i].fn;
  for (size_t i = 0; i < slx_shims_core_count; ++i)
    if (slx_streq(slx_shims_core[i].name, name)) return slx_shims_core[i].fn;
  for (size_t i = 0; i < slx_shims_sys_count; ++i)
    if (slx_streq(slx_shims_sys[i].name, name)) return slx_shims_sys[i].fn;
  for (size_t i = 0; i < slx_shims_dl_count; ++i)
    if (slx_streq(slx_shims_dl[i].name, name)) return slx_shims_dl[i].fn;
  for (size_t i = 0; i < sizeof k_alias / sizeof k_alias[0]; ++i)
    if (slx_streq(k_alias[i][0], name)) return slx_find_impl(k_alias[i][1]);
  for (size_t i = 0; i < sizeof k_passthrough / sizeof k_passthrough[0]; ++i)
    if (slx_streq(k_passthrough[i].name, name)) return k_passthrough[i].fn;
  return 0;
}
