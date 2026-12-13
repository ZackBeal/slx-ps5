// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
/* A separate Linux guest for controlled loader tracing checks; never linked
 * into Soloist or the production loader. Run only as a deliberate test.
 *
 * cc -O0 -fno-builtin -fPIE -pie -o trace_guest trace_guest.c -lpthread
 * mode: clean (default), guest (fault with guest FS), host (fault in strlen).
 * pthread_once calls back into the guest, exercising nested import pairing.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pthread_once_t once = PTHREAD_ONCE_INIT;
static void init(void) {
  void* p = malloc(32);
  if (!p) exit(2);
  memset(p, 0x5a, 32);
  free(p);
}
int main(int argc, char** argv) {
  puts("trace guest: nested import check");
  if (pthread_once(&once, init)) return 3;
  puts("trace guest: checkpoint reached");
  fflush(NULL); /* avoid an ELF COPY relocation for stdout */
  if (argc > 1 && !strcmp(argv[1], "guest")) {
    *(volatile unsigned*)0 = 1;
  } else if (argc > 1 && !strcmp(argv[1], "host")) {
    /* Resolve through the import trampoline; -fno-builtin prevents folding. */
    char* volatile p = NULL;
    return (int)strlen(p);
  }
  puts("trace guest: clean exit");
  return 0;
}
