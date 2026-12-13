# Tutorial: Find a priority inversion in a QNX 8.0 project before it reaches the target

A 10-minute, host-only exercise. You need Python 3.9+ and this repository —
no QNX SDP, no target hardware. The sample project and trace are synthetic,
with planted bugs, so your output will match this tutorial exactly.

## The idea in one paragraph

QNX protects you from priority inversion by default: a mutex created with
default attributes uses `PTHREAD_PRIO_INHERIT`, and a thread receiving a
message with `MsgReceive()` inherits the sender's priority. The failures
come from explicit opt-outs — `PTHREAD_PRIO_NONE` on a mutex,
`_NTO_CHF_FIXED_PRIORITY` on a channel — and from blocking calls
(`printf()`, `malloc()`, `system()`) in threads that were supposed to be
real-time. This tutorial finds both kinds, then proves the inversion from a
scheduling trace.

## Step 1: Audit the sample project

```console
$ python3 qnx_doctor.py audit examples/sample-qnx-project
QNX Doctor audit — examples/sample-qnx-project
1 error(s), 1 warning(s), 0 info

[ERROR  ] QNX003 main.c:15 — Mutex explicitly created with PTHREAD_PRIO_NONE: no priority inheritance
          hint: Use PTHREAD_PRIO_INHERIT (or PTHREAD_PRIO_PROTECT with a ceiling) to bound priority inversion.
[WARNING] QNX001 main.c:19 — printf() in target code: unbuffered console I/O can block a real-time thread
          hint: Prefer slog2 (slog2f) for target logging; keep printf for host-side tests.
```

Open `examples/sample-qnx-project/main.c`. Line 15 downgrades the log mutex
to `PTHREAD_PRIO_NONE`; line 19 logs with `printf()` even though `slog2` is
already in use. Note what is *not* flagged: the `qcc -Vgcc_ntoaarch64le`
build line in `common.mk`, and the `printf()` mentioned in the file's header
comment — comments and string literals are stripped before scanning.

**Fix it yourself:** change `PTHREAD_PRIO_NONE` to `PTHREAD_PRIO_INHERIT`
(or delete the `setprotocol` call — inheritance is the QNX default), delete
the `printf` line, and re-run. You should get `0 error(s), 0 warning(s)`.
Undo your edit afterwards if you want to repeat the exercise.

## Step 2: Prove the inversion from a trace

`examples/trace.csv` is a synthetic scheduling trace: `logger` (priority 10)
locks `log_mutex`, `control` (priority 30, 500 µs deadline) waits on it, and
`telemetry` (priority 20) runs in between — the classic three-thread
inversion.

```console
$ python3 qnx_doctor.py sched examples/trace.csv
QNX Doctor sched — examples/trace.csv (11 events)

thread               prio  acts  period mean     jitter   resp max misses
control                30     3        9,950        100        900      1
logger                 10     1            -          -          -      0

PRIORITY INVERSIONS DETECTED: 1
  t=120us mutex=log_mutex: control(p30) waits on logger(p10) while telemetry(p20) runs
  fix: PTHREAD_PRIO_INHERIT / PTHREAD_PRIO_PROTECT on that mutex.
```

`control`'s worst response time is 900 µs against a 500 µs deadline: one
miss, caused by the mutex protocol you found in Step 1. To use this on your
own project, export `time_us,thread,event,priority,mutex,deadline_us` rows
(events: `release/start/finish/lock/unlock/wait`) from your logging or a
converted tracelogger capture. Malformed rows are rejected with their line
number rather than silently skipped.

## Step 3: Gate the image contents

Before a binary goes into a QNX image, check it was built by the right
toolchain:

```console
$ python3 qnx_doctor.py elf /bin/true
QNX Doctor elf — /bin/true
  class: 64-bit little-endian, x86_64, shared-object
  interpreter: /lib64/ld-linux-x86-64.so.2
  QNX markers: (none)
  verdict: looks like a Linux/glibc binary — it will not run on QNX; rebuild with qcc and a -V variant
```

The interpreter is read from the ELF `PT_INTERP` header, so a QNX binary's
`ldqnx` linker is recognised the same way. Exit codes are CI-friendly
(0 clean / 1 findings / 2 usage error), and every command accepts `--json`:

```yaml
- run: python3 qnx_doctor.py audit . --fail-on warning --json > qnx-audit.json
```

## What to try next

- Run `audit` on a real QNX project tree and triage the findings by rule ID.
- Add a `_NTO_CHF_FIXED_PRIORITY` channel or a `PTHREAD_PRIO_PROTECT` mutex
  without a ceiling to the sample and watch QNX009/QNX010 fire.
- Read the "Honest limitations" section of the README: this is a lexical
  linter and a trace analyser, not a compiler or a live-target debugger.

Independent open-source project; not affiliated with or endorsed by
BlackBerry or QNX. Sample data is synthetic.
