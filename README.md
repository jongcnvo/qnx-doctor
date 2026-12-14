# QNX Doctor

A host-side audit and scheduling-analysis tool for **QNX 8.0** projects.
It runs on your development host (Linux / macOS / Windows, Python 3.9+,
standard library only — nothing to install) and catches the mistakes that
otherwise only show up late, on the target, in front of a customer.

Built for the **Developer Tooling & Host Tools** category of the
QNX Global Hackathon (Devpost). Independent open-source project; not
affiliated with or endorsed by BlackBerry or QNX.

## 60-second try (no install, no QNX SDP needed)

```console
$ python3 qnx_doctor.py audit examples/sample-qnx-project   # 2 planted bugs
$ python3 qnx_doctor.py sched examples/trace.csv            # 1 inversion named
$ python3 qnx_doctor.py elf /bin/true                       # wrong-toolchain gate
$ python3 -m unittest discover -s tests -v                  # 30 tests
```

The sample project and trace are synthetic, with planted bugs, so every
output below reproduces exactly. QNX Doctor is a host tool: it has not
been run on QNX hardware or a QNX target image, and does not claim to.

## Why

QNX gives you a real-time microkernel, priority inheritance, slog2 and
message passing — and a dozen quiet ways to defeat all of them: a mutex
created with `PTHREAD_PRIO_NONE`, `printf()` blocking a control thread,
`malloc()` in a periodic path, a host `gcc` binary that somehow got into
the target image, a build that never pinned its `-V` variant. QNX Doctor
turns those code-review conversations into a command you can run in CI.

## Commands

### `audit` — lint a QNX project tree

```console
$ python3 qnx_doctor.py audit examples/sample-qnx-project
QNX Doctor audit — examples/sample-qnx-project
1 error(s), 1 warning(s), 0 info

[ERROR  ] QNX003 main.c:15 — Mutex explicitly created with PTHREAD_PRIO_NONE: no priority inheritance
          hint: Use PTHREAD_PRIO_INHERIT (or PTHREAD_PRIO_PROTECT with a ceiling) to bound priority inversion.
[WARNING] QNX001 main.c:19 — printf() in target code: unbuffered console I/O can block a real-time thread
          hint: Prefer slog2 (slog2f) for target logging; keep printf for host-side tests.
```

Rules cover: host compiler instead of `qcc`/`q++` (QNX102), missing `-V`
target variant (QNX103), no target CPU named (QNX104), Linux headers
(QNX007), `PTHREAD_PRIO_NONE` (QNX003), `_NTO_CHF_FIXED_PRIORITY` disabling
message-driven priority inheritance (QNX009), `PTHREAD_PRIO_PROTECT`
without a priority ceiling (QNX010), `ClockPeriod()` changing the
system-wide tick (QNX011), `printf`/`sleep`/`usleep`/malloc-family/`system`
in target code (QNX001/002/006/008), `pthread_create` priority hygiene
(QNX004, suppressed when the file sets a scheduling policy/priority),
blocking `MsgSend` notes (QNX005), and missing `slog2` (QNX106).
Comments and string literals are stripped before scanning, so a rule
mentioned in a comment never fires. Deliberately **not** flagged: a
default mutex or `ChannelCreate(0)` — on QNX both inherit priority by
default, and flagging them would be a false positive.

### `sched` — analyse a scheduling trace

Feed it a CSV (`time_us,thread,event[,priority,mutex,deadline_us]`, events:
`release/start/finish/lock/unlock/wait`) exported from your own logging or
converted from tracelogger output:

```console
$ python3 qnx_doctor.py sched examples/trace.csv
thread               prio  acts  period mean     jitter   resp max misses
control                30     3        9,950        100        900      1
logger                 10     1            -          -          -      0

PRIORITY INVERSIONS DETECTED: 1
  t=120us mutex=log_mutex: control(p30) waits on logger(p10) while telemetry(p20) runs
  fix: PTHREAD_PRIO_INHERIT / PTHREAD_PRIO_PROTECT on that mutex.
```

Per thread it reports activations, period mean/min/max, jitter, worst-case
response time (plus p95 in `--json` output) and deadline misses — and it
names the exact three threads in every priority inversion — including when
the medium-priority thread was already running before the waiter blocked —
which is the part that takes a human an afternoon. Unknown event names, missing mutex
names and malformed numbers are rejected with the CSV line number instead
of being silently ignored.

### `elf` — check a binary before it goes into the image

```console
$ python3 qnx_doctor.py elf /bin/true
QNX Doctor elf — /bin/true
  class: 64-bit little-endian, x86_64, shared-object
  interpreter: /lib64/ld-linux-x86-64.so.2
  QNX markers: (none)
  verdict: looks like a Linux/glibc binary — it will not run on QNX; rebuild with qcc and a -V variant
```

The interpreter is read from the ELF `PT_INTERP` program header (a QNX
binary's `ldqnx` linker is recognised the same way), with QNX marker
strings (`slog2`, `MsgSend`, `neutrino`, …) as a secondary signal. A
glibc Linux binary is flagged with the rebuild instruction instead of
failing mysteriously on the target; a non-ELF or inconclusive file also
fails the gate (exit 1) rather than passing silently.

## CI use

Every command supports `--json` and exits `0` (clean), `1` (findings;
for `audit`, findings at or above `--fail-on`, default `error`) or `2`
(usage/IO error):

```yaml
- run: python3 qnx_doctor.py audit . --fail-on warning --json > qnx-audit.json
```

## Build & run (QNX specifics)

- **Host tool**: runs on Windows/macOS/Linux; no QNX SDP needed to run it.
- **Target it supports**: QNX SDP 8.0 projects built with `qcc`/`q++`
  (e.g. `-Vgcc_ntoaarch64le`, `-Vgcc_ntox86_64`), recursive-make
  (`common.mk`) or CMake layouts, QEMU or hardware targets.
- **Run**: `python3 qnx_doctor.py audit <your-qnx-project>`
- **Test**: `python3 -m unittest discover -s tests -v` (30 tests, stdlib only)

## Evidence of QNX 8.0 use (for hackathon reviewers)

This is a host tool for QNX 8.0 development, not software that runs on
QNX. The QNX-specific surface is: `qcc`/`q++` and `-V` variant checks
(QNX102/103) and `QNX_TARGET`/`QNX_HOST` checks (QNX105) in
`audit_project()`; mutex-protocol rules for `PTHREAD_PRIO_NONE` /
`PTHREAD_PRIO_PROTECT` (QNX003/010); the `_NTO_CHF_FIXED_PRIORITY`
channel-flag rule (QNX009); `slog2`/`MsgSend`/`ClockPeriod` rules
(QNX005/106/011); `ldqnx` interpreter recognition in `inspect_elf()`;
and the synthetic sample project in `examples/sample-qnx-project/`
(`common.mk` with `qcc -Vgcc_ntoaarch64le`, `main.c` using
`sys/neutrino.h` and `slog2.h`) whose audit output is reproduced above
and locked in by an integration test. No QNX SDP, QEMU image or target
hardware was used to build or test this tool.

## Honest limitations

- `audit` is a lexical linter, not a compiler: it does not preprocess or
  type-check, and a determined macro can hide a call from it.
- `sched` analyses the trace you give it; it does not attach to a live
  target or parse binary tracelogger `.kev` files (CSV conversion is yours).
- `elf` reads `PT_INTERP` exactly, but QNX marker detection is heuristic;
  a stripped binary may show no markers and be reported inconclusive.

## License

MIT — see `LICENSE`.

## AI disclosure

AI assistance was used to develop this project under human direction; all results shown were produced by actually running the code in this package. Python standard library only; examples/ sample project is self-written for this package.
