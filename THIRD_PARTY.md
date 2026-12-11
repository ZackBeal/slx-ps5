# Third-party components

slx itself is GPL-3.0-or-later (see `LICENSE`). It uses the following
third-party components:

- **ps5-payload-sdk v0.50** (https://github.com/ps5-payload-dev/sdk): the
  PS5 payload SDK. Its runtime is linked into `slx.elf`/`slx-sup.elf` at
  build time; see that project's repository for its license and terms. The
  SDK is not vendored in this repository — `build-ps5.sh` builds against a
  local copy pointed to by `PS5_PAYLOAD_SDK`.
- **PulseAudio headers**: used at build time only, for the public
  `pulse/*.h` API types that `fakepulse/fake_pulse.c` implements. The
  PulseAudio library itself is not linked, and no PulseAudio code is
  included in slx; the fake libpulse is an implementation written against
  those headers. At build time `build-ps5.sh` copies the host's
  `/usr/include/pulse` headers alongside the build output.
