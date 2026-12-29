#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 ZackBeal
# Builds slx.elf (loader) and slx-sup.elf (startup supervisor, embeds slx.elf) with
# the pinned PS5 payload SDK. Output: dist/ (override with OUT=...). PulseAudio headers are only
# needed for types (copied from the host's /usr/include/pulse into PULSE_INC).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# Local paths (SDK, VM) can go in .env.local at the repo root (git-ignored).
[ -f "$here/.env.local" ] && . "$here/.env.local"
export PS5_PAYLOAD_SDK=${PS5_PAYLOAD_SDK:-/opt/ps5-payload-sdk}
export LLVM_CONFIG=${LLVM_CONFIG:-/usr/bin/llvm-config}
out=${OUT:-$here/dist}
inc=${PULSE_INC:-$out/include}
mkdir -p "$out" "$inc"
[[ -d $inc/pulse ]] || cp -r /usr/include/pulse "$inc/"
CC=$PS5_PAYLOAD_SDK/bin/prospero-clang
# Version string for the startup log (git describe of this repo).
SLX_VERSION=$(git -C "$here" describe --tags --always --dirty 2>/dev/null || echo unknown)
[ -n "$SLX_VERSION" ] || SLX_VERSION=unknown
cd "$here"
$CC -O2 -Wall -Wno-unused-parameter -I. -I"$inc" -DSLX_BUILTIN -DSLX_PS5 -ffile-prefix-map="$here/=" -DSLX_VERSION="\"$SLX_VERSION\"" -o "$out/slx.elf" \
  slx.c call_hooks.c trace_ring.c trace_session.c shims.c shims_core.c shims_sys.c shims_dl.c shadow_sync.c tramp.S ctx.S fakepulse/fake_pulse.c -lkernel -lSceNetCtl -Wl,--build-id=md5
$CC -O2 -Wall -ffile-prefix-map="$here/=" -DSLX_ELF_PATH="\"$out/slx.elf\"" -o "$out/slx-sup.elf" sup.c -lkernel -Wl,--build-id=md5
sha256sum "$out/slx.elf" "$out/slx-sup.elf"
