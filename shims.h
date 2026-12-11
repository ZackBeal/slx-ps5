// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 ZackBeal
#pragma once
#include <stddef.h>
typedef struct { const char* name; void* fn; } slx_shim;
extern const slx_shim slx_shims_core[];
extern const size_t slx_shims_core_count;
extern const slx_shim slx_shims_sys[];
extern const size_t slx_shims_sys_count;
extern const slx_shim slx_shims_dl[];
extern const size_t slx_shims_dl_count;
extern const slx_shim slx_raw_imports[];
extern const size_t slx_raw_imports_count;
int slx_clock_to_host(int linux_clock);
long slx_getdents64(int fd, void* buf, size_t n);
