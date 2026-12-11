// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
// The console's DNS server from its own network settings (libSceNetCtl), as a dotted IPv4
// string. Payloads have no /etc/resolv.conf; this spares users typing their router's address.
// Shared by radio305 (C++) and slx (C). PS5 builds only; link SceNetCtl.
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif
int sceNetCtlInit(void);
int sceNetCtlGetInfo(int code, void* info);
#ifdef __cplusplus
}
#endif

// SceNetCtlInfo codes (as on the PS4): 17 primary DNS, 18 secondary DNS. The info is a union
// whose largest member is 256 bytes; the DNS members are char[16].
static inline int sr_console_dns(char out[16]) {
  union {
    char s[16];
    unsigned char raw[512];
  } info;
  sceNetCtlInit(); /* may report "already initialised": not an error here */
  for (int code = 17; code <= 18; ++code) {
    memset(&info, 0, sizeof info);
    if (sceNetCtlGetInfo(code, &info) != 0) continue;
    info.s[15] = 0;
    struct in_addr a;
    if (inet_pton(AF_INET, info.s, &a) != 1 || a.s_addr == 0) continue;
    memcpy(out, info.s, 16);
    return 1;
  }
  return 0;
}
