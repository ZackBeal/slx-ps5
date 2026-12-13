# slx

slx is a loader that runs unmodified Linux x86-64 ELF programs on a
PlayStation 5 (PS5 payload environment, ps5-payload-sdk v0.50). It loads the
guest image itself, gives every guest thread a glibc-layout TCB in `%fs`, and
routes each imported libc symbol through a stub that switches `%fs` to the
host for the duration of the call. Implementations of the imported symbols
live in `shims*.c`; an import with no implementation stops the program and
names itself in the log. The guest's code is never modified.

Its main user today is Spotify's Soloist client, run unmodified, as part of
[Radio 305](https://github.com/ZackBeal/radio305-ps5), which plays Spotify
inside GTA VI's radio on the PS5. Soloist is tiny and polls its audio device,
so slx gives it a fake sound server instead.

## What works

- **ELF loading and shims** for libc, syscalls, threads, sockets, files and
  `dlopen` (see `slx.c`, `shims*.c`, `tramp.S`, `ctx.S`). Guest threads run
  with a glibc-layout `%fs` base; host calls switch to the host's.
- **Built-in fake libpulse** (`fakepulse/fake_pulse.c`): enough of the
  PulseAudio threaded-mainloop/context/playback-stream API for Soloist to
  play into, with no sound server. `dlopen("libpulse.so.0")` resolves
  to the built-in implementation (`libpipewire` is not provided). Audio is resampled
  to s16le stereo 48 kHz and paced like a real sound card, then sent out
  over a socket or to a file (see "Audio stream format" below).
- **DNS**: payloads have no `/etc/resolv.conf`. On the PS5, configuration
  uses `SLX_DNS` if set; if `SLX_DNS` is unset or `auto`, slx reads the
  console's own DNS server from its network settings. Set a server
  explicitly (for example your router) with `env=SLX_DNS=<address>` in
  `slx.conf` if the console has none configured.
- **CA bundle redirect**: guest opens of `/etc/ssl/certs/ca-certificates.crt`
  are redirected to a bundle slx controls — `$SLX_CA_BUNDLE` if set, else
  `ca-bundle.pem` next to slx (on the PS5, `/data/soloist/ca-bundle.pem`).
- **Supervisor**: `build-ps5.sh` also builds `slx-sup.elf`, which embeds
  `slx.elf`, sends it to elfldr itself, and works around Soloist's one raw
  Linux system call at startup. With `supervised=1` in `slx.conf`, slx waits
  for the supervisor to attach before starting the guest.
- **One-shot API key setup (Soloist)**: if `/data/soloist/api-key.txt`
  exists when slx starts, it is removed as soon as it is opened, fed to
  `<exe> setup-api-key` on standard input (with `--data-dir` carried over
  from the configured arguments, if any), and slx exits after that one run.
  Soloist saves the key in its data directory; upload the file again if a
  setup attempt fails.

## Configuration: `/data/soloist/slx.conf`

elfldr passes no arguments, so on the PS5 slx first reads
`/data/soloist/slx.conf`, one `key=value` per line (`#` comments and lines
without `=` are ignored):

| Key | Meaning |
| --- | --- |
| `exe=` | Path of the Linux program to run, e.g. `exe=/data/soloist/soloist` |
| `arg=` | One guest argument (repeatable) |
| `env=` | One environment assignment (repeatable), e.g. `env=HOME=/data/soloist` |
| `stdin=` | Optional file fed to the guest as standard input |
| `log=` | File for the guest's stdout+stderr, e.g. `log=/data/soloist/slx.log` |
| `supervised=1` | Wait for `slx-sup.elf` to attach first |

Environment variables used by slx and the fake libpulse include `SLX_DNS`,
`SLX_CA_BUNDLE`, `SLX_VERBOSE`, `SR_PULSE_OUT` and `SR_PULSE_LOG=1` (log
every fake-libpulse call to stderr). Set them with `env=` lines.

### Bounded tracing (development candidate)

`env=SLX_TRACE=/data/soloist/trace.txt` enables an in-memory import trace and
the crash handler. Entries and returns do no formatting or file I/O. The file
initially contains an import-ID dictionary; a caught fatal signal or clean
exit writes the recent records. A forced kill or power loss cannot dump memory.

Each thread retains 256 events, with 128 lifetime thread slots (about 2 MiB).
Retired slots remain readable; exhaustion is marked `thread_pool_exhausted`.
`kind=1` means entry (`value` is the caller's return address), `kind=2` return
(`value` is the import's return value). Sequences order events within a thread,
not across threads. A dump finishes with `TRACE1 end`; missing events may have
wrapped or been interrupted. The first output descriptor stays open for the
process lifetime; later path changes are rejected. Internal tracing windows
cannot replace an already active startup trace.
If a crash interrupts an existing dump, it uses the separately reserved
`trace.txt.emergency` file instead of waiting or mixing records. Collect that
file too if nonempty. Configuration requires both output files to open.

Host tests cover the production hooks and recorder. PS5 signal delivery and
Spotify startup/playback with this implementation still require live testing.

## Files under `/data/soloist`

| File | Purpose |
| --- | --- |
| `slx.conf` | Configuration above |
| `slx.pid` | slx's pid, written at startup and removed on a clean stop; a supervisor/watchdog restarts slx only if it outlives the process |
| `quit` | Create this file (e.g. over FTP) to stop slx; it is removed when seen |
| `slx.log` | Guest stdout/stderr when `log=` points here (slx's own log lines go to stderr) |
| `api-key.txt` | One-shot Soloist API key setup; consumed and removed at startup |
| `sup.attached` | Created by the supervisor; slx waits for it when `supervised=1` |
| `ca-bundle.pem` | CA certificates served to the guest (see above) |

## Audio stream format

With `SR_PULSE_OUT=tcp:127.0.0.1:9204` (for example), the fake libpulse
sends framed audio over TCP to a listener (Radio 305's net source). Frames
are `[u8 type][u32 little-endian length][payload]`:

| Type | Meaning |
| --- | --- |
| 1 | PCM: s16le stereo 48 kHz, any length in whole frames |
| 2 | META: UTF-8 `title\nartist\nalbum\ntrackId` |
| 3 | COVER: JPEG/PNG bytes |
| 4 | FLUSH: empty; drop buffered audio (track change, seek) |
| 5 | STATE: 1 byte, 1 = playing, 0 = paused |

What the fake libpulse in this repo actually sends is a subset: type 1 PCM,
and an empty type 4 FLUSH frame right before the next audio after the
client calls `pa_stream_flush` (Soloist does this on every skip and seek, so
the new song does not queue behind the old one). It never sends META,
COVER or STATE; in Radio 305 those arrive through a different channel
(Soloist's WebSocket API). The reverse direction (listener to fake libpulse
over the same TCP connection) is plain text lines: `next`, `prev`, `pause`,
`resume`.

Without `tcp:`, `SR_PULSE_OUT=unix:/path` sends the same PCM unframed to a
local stream socket, and `SR_PULSE_OUT=/path` writes it to a file (testing).

## Building

Host tests (need PulseAudio headers, e.g. the `libpulse-dev` package):

```sh
make test
```

This runs fakepulse flush/teardown tests and `tests/trace_test.c`, which links
the production call hooks, trace session and ring. The trace harness supplies
host TLS/errno translation stubs; it does not emulate PS5 FS switching.

PS5 payloads (`dist/slx.elf` and `dist/slx-sup.elf`). Needs the PS5 payload
SDK (set `PS5_PAYLOAD_SDK`, or put it in a git-ignored `.env.local`) and
PulseAudio headers under `/usr/include/pulse` (used for types only):

```sh
LLVM_CONFIG=/usr/bin/llvm-config ./build-ps5.sh
```

Output goes to `dist/` in this repo (override with `OUT=...`). The version
string in the startup log is `git describe` of this repo (`SLX_VERSION`),
falling back to `unknown`.

Host (FreeBSD/VM) build of the loader itself:

```sh
make slx   # ./slx /path/to/a-linux-program [args...]
```

## License

Copyright (C) 2026 ZackBeal. GPL-3.0-or-later; see `LICENSE`. Developed with AI assistance. Third-party components are listed in
`THIRD_PARTY.md`.
