#!/usr/bin/env bash
# Builds slx.elf (loader) and slx-sup.elf (startup supervisor, embeds slx.elf) with
# the pinned PS5 payload SDK. Output: dist/soloist-ps5/. PulseAudio headers are only
# needed for types (copied from the host's /usr/include/pulse into PULSE_INC).
set -euo pipefail
# Local paths (SDK, VM) can go in .env.local at the repo root (git-ignored).
here_root=$(cd "$(dirname "$0")/../.." && pwd)
[ -f "$here_root/.env.local" ] && . "$here_root/.env.local"
export PS5_PAYLOAD_SDK=${PS5_PAYLOAD_SDK:-/opt/ps5-payload-sdk}
export LLVM_CONFIG=${LLVM_CONFIG:-/usr/bin/llvm-config}
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/../../dist/soloist-ps5}
inc=${PULSE_INC:-$out/include}
mkdir -p "$out" "$inc"
[[ -d $inc/pulse ]] || cp -r /usr/include/pulse "$inc/"
CC=$PS5_PAYLOAD_SDK/bin/prospero-clang
# Version string for the startup log (same git describe as the top-level CMake build).
SR_VERSION=$(git -C "$here_root" describe --tags --always --dirty 2>/dev/null || echo unknown)
[ -n "$SR_VERSION" ] || SR_VERSION=unknown
cd "$here"
$CC -O2 -Wall -Wno-unused-parameter -I. -I"$inc" -DSLX_BUILTIN -DSLX_PS5 -DSR_VERSION="\"$SR_VERSION\"" -o "$out/slx.elf" \
  slx.c shims.c shims_core.c shims_sys.c shims_dl.c tramp.S ctx.S ../../src/fakepulse/fake_pulse.c -lkernel -lSceNetCtl
$CC -O2 -Wall -DSLX_ELF_PATH="\"$out/slx.elf\"" -o "$out/slx-sup.elf" sup.c -lkernel
sha256sum "$out/slx.elf" "$out/slx-sup.elf"
