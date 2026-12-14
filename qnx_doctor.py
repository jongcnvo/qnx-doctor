#!/usr/bin/env python3
"""QNX Doctor — a host-side audit and scheduling-analysis tool for QNX 8.0 projects.

QNX Doctor runs on the development host (Linux/macOS/Windows, Python 3.9+,
standard library only) and helps engineers catch the mistakes that only show
up late on a QNX target:

  audit   Walk a QNX project tree and lint the build setup: qcc/q++ usage,
          -V target variants, common.mk / Makefile structure, slog2 logging,
          thread-priority and mutex-protocol hygiene in C/C++ sources.
  sched   Analyse a scheduling trace (CSV exported from your own logging or
          converted from tracelogger output): per-thread period jitter,
          worst-case response time, deadline misses, and a priority-inversion
          detector (a low-priority thread holds a mutex while a high-priority
          thread waits and a medium-priority thread runs).
  elf     Inspect an ELF binary before you ship it to the target: machine,
          endianness, interpreter and QNX markers, so a glibc Linux binary
          does not silently end up in a QNX image.

Every command emits human-readable text by default and machine-readable JSON
with --json, and uses CI-friendly exit codes:
  0 = clean, 1 = findings at/above the --fail-on severity, 2 = usage/IO error.

This is an independent open-source tool. It is not affiliated with or
endorsed by BlackBerry or QNX. "QNX" is a trademark of its owner; it is used
here only to describe what the tool supports.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import struct
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

VERSION = "1.0.0"
SEVERITIES = ("info", "warning", "error")


@dataclass
class Finding:
    rule: str
    severity: str  # info | warning | error
    path: str
    line: int | None
    message: str
    hint: str = ""


# --------------------------------------------------------------------------- #
# audit: project-tree linting
# --------------------------------------------------------------------------- #

SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"}
BUILD_NAMES = {"common.mk", "Makefile", "makefile", "CMakeLists.txt"}
QNX_CPUS = ("aarch64le", "armle-v7", "x86_64", "x86", "ppcbe", "mipsle")

# (rule, severity, regex, message, hint) applied per source line.
SOURCE_RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "QNX001", "warning", re.compile(r"\bprintf\s*\("),
        "printf() in target code: unbuffered console I/O can block a real-time thread",
        "Prefer slog2 (slog2f) for target logging; keep printf for host-side tests.",
    ),
    (
        "QNX002", "warning", re.compile(r"\b(?:sleep|usleep)\s*\("),
        "sleep()/usleep() coarse blocking delay in target code",
        "Use delay()/nanosleep()/timer_create() so the thread stays schedulable.",
    ),
    (
        "QNX003", "error", re.compile(r"PTHREAD_PRIO_NONE"),
        "Mutex explicitly created with PTHREAD_PRIO_NONE: no priority inheritance",
        "Use PTHREAD_PRIO_INHERIT (or PTHREAD_PRIO_PROTECT with a ceiling) to bound priority inversion.",
    ),
    (
        "QNX004", "warning", re.compile(r"\bpthread_create\s*\("),
        "pthread_create() seen: verify the thread gets an explicit scheduling policy/priority",
        "QNX defaults inherit the creator's priority; set sched_param explicitly for real-time threads.",
    ),
    (
        "QNX005", "info", re.compile(r"\bMsgSend\s*\("),
        "MsgSend() IPC: the sender blocks until the server replies",
        "Check the server thread priority and consider MsgSendPulse() for non-blocking notifications.",
    ),
    (
        "QNX006", "warning", re.compile(r"\b(?:malloc|calloc|realloc|strdup)\s*\("),
        "malloc-family allocation in target code: heap allocation is not bounded-time",
        "Allocate pools at init time; avoid malloc/free in periodic real-time paths.",
    ),
    (
        "QNX007", "error", re.compile(r"#include\s*<linux/"),
        "Linux kernel header included: this will not build with qcc for QNX",
        "Replace with the QNX equivalent (sys/neutrino.h, hw/*, io-* resource-manager headers).",
    ),
    (
        "QNX008", "warning", re.compile(r"\bsystem\s*\("),
        "system() spawns a shell on the target: slow, and a quoting/injection risk",
        "Use spawn()/posix_spawn() with an explicit argv, or a resource-manager call.",
    ),
    (
        "QNX009", "warning", re.compile(r"_NTO_CHF_FIXED_PRIORITY"),
        "Channel flag _NTO_CHF_FIXED_PRIORITY disables QNX message-driven priority inheritance",
        "Drop the flag so a MsgReceive() server thread inherits the client's priority, "
        "unless fixed priority is a deliberate, documented design choice.",
    ),
    (
        "QNX011", "warning", re.compile(r"\bClockPeriod\s*\("),
        "ClockPeriod() changes the system-wide clock tick for every process",
        "Prefer timer_create()/delay() for per-thread timing; changing the tick "
        "affects timeouts and scheduling system-wide.",
    ),
]


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _code_lines(text: str) -> list[str]:
    """Return source lines with comments removed and string/char literal
    contents blanked (delimiters kept), preserving line numbering.

    This keeps the lexical rules from firing on ``printf(`` mentioned in a
    comment or inside a string, while ``system("")`` still matches QNX008
    and ``#include <linux/...>`` is left intact.
    """
    out: list[str] = []
    in_block = False
    for line in text.splitlines():
        buf: list[str] = []
        i, n = 0, len(line)
        while i < n:
            if in_block:
                end = line.find("*/", i)
                if end == -1:
                    i = n
                else:
                    in_block = False
                    i = end + 2
                continue
            two = line[i:i + 2]
            if two == "//":
                break
            if two == "/*":
                in_block = True
                i += 2
                continue
            ch = line[i]
            if ch in "\"'":
                # A quote right after an identifier/digit is a C++ digit
                # separator or similar, not a literal opener.
                if ch == "'" and buf and (buf[-1].isalnum() or buf[-1] == "_"):
                    buf.append(ch)
                    i += 1
                    continue
                buf.append(ch)
                i += 1
                while i < n and line[i] != ch:
                    i += 2 if line[i] == "\\" else 1
                if i < n:
                    buf.append(ch)
                    i += 1
                continue
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def audit_project(root: Path) -> list[Finding]:
    """Lint a QNX project tree rooted at *root* and return findings."""
    findings: list[Finding] = []
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")

    build_files: list[Path] = []
    source_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__"}]
        for name in filenames:
            p = Path(dirpath) / name
            if name in BUILD_NAMES or name.endswith(".mk"):
                build_files.append(p)
            elif p.suffix.lower() in SOURCE_SUFFIXES:
                source_files.append(p)

    rel = lambda p: str(p.relative_to(root))  # noqa: E731

    if not build_files:
        findings.append(Finding(
            "QNX100", "error", ".", None,
            "No build files found (common.mk / Makefile / CMakeLists.txt)",
            "A QNX recursive-make project normally has a common.mk plus per-CPU Makefiles.",
        ))
    if not source_files:
        findings.append(Finding(
            "QNX101", "warning", ".", None,
            "No C/C++ sources found under the project root",
            "Point qnx-doctor at the directory that contains your target sources.",
        ))

    build_blob = ""
    for bf in build_files:
        # Strip make/CMake comments so "# do not use gcc" is not a finding,
        # and decide the -V question per file (a variant pinned on another
        # line of the same file, e.g. VARIANT = -Vgcc_ntoaarch64le, counts).
        lines = [ln.split("#", 1)[0] for ln in _read_text(bf).splitlines()]
        build_blob += "\n" + "\n".join(lines)
        file_has_variant = any("-V" in ln for ln in lines)
        for lineno, line in enumerate(lines, 1):
            if re.search(r"\b(gcc|g\+\+|clang)\b", line) and "qcc" not in line:
                findings.append(Finding(
                    "QNX102", "error", rel(bf), lineno,
                    "Host compiler invoked directly instead of qcc/q++",
                    "Build target code with qcc/q++ and an explicit -V<gcc_ver>,<cpu> variant.",
                ))
            if ("qcc" in line or "q++" in line) and not file_has_variant:
                findings.append(Finding(
                    "QNX103", "warning", rel(bf), lineno,
                    "qcc/q++ invocation without an explicit -V target variant",
                    "Pin the variant, e.g. -Vgcc_ntoaarch64le, so host and CI builds agree.",
                ))

    if build_files and not any(cpu in build_blob for cpu in QNX_CPUS):
        findings.append(Finding(
            "QNX104", "warning", ".", None,
            "No QNX target CPU (aarch64le / armle-v7 / x86_64 / ...) named in build files",
            "Name the target CPU explicitly; 'it built on my host' is not a QNX target.",
        ))
    if build_files and "QNX_TARGET" not in build_blob and "QNX_HOST" not in build_blob:
        findings.append(Finding(
            "QNX105", "info", ".", None,
            "Build files never reference QNX_TARGET/QNX_HOST",
            "Referencing the SDP environment makes the build reproducible on another host.",
        ))

    uses_slog2 = False
    for sf in source_files:
        code_lines = _code_lines(_read_text(sf))
        code_blob = "\n".join(code_lines)
        if "slog2" in code_blob:
            uses_slog2 = True
        # File-level context: pthread_create is only a hygiene note when the
        # file never sets a scheduling policy/priority anywhere.
        sets_priority = any(tok in code_blob for tok in (
            "pthread_attr_setschedparam", "pthread_attr_setschedpolicy",
            "pthread_setschedparam", "sched_param"))
        for lineno, code in enumerate(code_lines, 1):
            for rule, severity, pattern, message, hint in SOURCE_RULES:
                if rule == "QNX004" and sets_priority:
                    continue
                if pattern.search(code):
                    findings.append(Finding(rule, severity, rel(sf), lineno, message, hint))
        # QNX010: PTHREAD_PRIO_PROTECT without a ceiling anywhere in the file
        # silently behaves like no protocol at all.
        if "PTHREAD_PRIO_PROTECT" in code_blob and "setprioceiling" not in code_blob:
            lineno = next(i for i, ln in enumerate(code_lines, 1)
                          if "PTHREAD_PRIO_PROTECT" in ln)
            findings.append(Finding(
                "QNX010", "warning", rel(sf), lineno,
                "PTHREAD_PRIO_PROTECT used but no priority ceiling is set in this file",
                "Call pthread_mutexattr_setprioceiling() with the highest user "
                "priority, or use PTHREAD_PRIO_INHERIT.",
            ))

    if source_files and not uses_slog2:
        findings.append(Finding(
            "QNX106", "info", ".", None,
            "No slog2 usage found in target sources",
            "slog2 gives you bounded, timestamped target logs you can pull with slog2info.",
        ))

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity) * -1, f.path, f.line or 0, f.rule))
    return findings


# --------------------------------------------------------------------------- #
# sched: scheduling-trace analysis
# --------------------------------------------------------------------------- #

@dataclass
class ThreadStats:
    thread: str
    priority: int | None = None
    activations: int = 0
    period_us_min: float | None = None
    period_us_max: float | None = None
    period_us_mean: float | None = None
    jitter_us: float | None = None
    response_us_max: float | None = None
    response_us_p95: float | None = None
    deadline_misses: int = 0


@dataclass
class SchedReport:
    threads: list[ThreadStats] = field(default_factory=list)
    inversions: list[dict] = field(default_factory=list)
    events: int = 0


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round(pct / 100.0 * (len(sorted_values) - 1))))
    return sorted_values[idx]


def analyse_trace(rows: list[dict]) -> SchedReport:
    """Analyse trace rows with keys: time_us, thread, event[, priority, mutex, deadline_us].

    Events: release, start, finish, lock, unlock, wait.
    """
    report = SchedReport(events=len(rows))
    rows = sorted(rows, key=lambda r: r["time_us"])

    releases: dict[str, list[float]] = defaultdict(list)
    pending_release: dict[str, list[float]] = defaultdict(list)
    responses: dict[str, list[float]] = defaultdict(list)
    deadlines: dict[str, float] = {}
    priorities: dict[str, int] = {}
    misses: dict[str, int] = defaultdict(int)

    holder: dict[str, str] = {}          # mutex -> thread holding it
    waiting: dict[str, str] = {}         # thread -> mutex it waits on
    running: set[str] = set()
    reported: set[tuple] = set()         # inversions already named for a wait

    def check_inversions(t: float, mediums) -> None:
        """Name an inversion for each medium thread running at time *t*
        while a higher-priority thread waits on a lower-priority holder.
        Called both when a medium thread starts and when a waiter starts
        waiting, so an inversion is caught regardless of which came first."""
        for medium in mediums:
            for waiter, mutex in list(waiting.items()):
                low = holder.get(mutex)
                if low is None or waiter == medium or low == medium:
                    continue
                pw = priorities.get(waiter)
                pm = priorities.get(medium)
                pl = priorities.get(low)
                key = (waiter, mutex, low, medium)
                if None not in (pw, pm, pl) and pl < pm < pw \
                        and key not in reported:
                    reported.add(key)
                    report.inversions.append({
                        "time_us": t, "mutex": mutex,
                        "holder": low, "holder_priority": pl,
                        "waiter": waiter, "waiter_priority": pw,
                        "running_medium": medium, "medium_priority": pm,
                    })

    for row in rows:
        t, thread, event = row["time_us"], row["thread"], row["event"]
        if row.get("priority") is not None:
            priorities[thread] = int(row["priority"])
        if row.get("deadline_us") is not None:
            deadlines[thread] = float(row["deadline_us"])

        if event == "release":
            releases[thread].append(t)
            pending_release[thread].append(t)
        elif event == "start":
            running.add(thread)
            check_inversions(t, [thread])
        elif event == "finish":
            running.discard(thread)
            if pending_release[thread]:
                rel_t = pending_release[thread].pop(0)
                response = t - rel_t
                responses[thread].append(response)
                if thread in deadlines and response > deadlines[thread]:
                    misses[thread] += 1
        elif event == "lock":
            holder[row["mutex"]] = thread
            waiting.pop(thread, None)
            reported = {k for k in reported if k[0] != thread}
            # The waiter may already be blocked and a medium thread already
            # running when the holder finally locks; no later start/wait
            # event would reveal that inversion.
            check_inversions(t, sorted(running))
        elif event == "unlock":
            # Only the actual holder's unlock releases waiters. An unlock
            # of a mutex nobody holds (truncated/merged trace) must not
            # erase a real wait and hide a later inversion.
            if holder.get(row["mutex"]) == thread:
                holder.pop(row["mutex"], None)
                # The waiter can proceed now; a stale wait must not produce
                # phantom inversions if the mutex is re-locked later.
                for waiter, mutex in list(waiting.items()):
                    if mutex == row["mutex"]:
                        del waiting[waiter]
                reported = {k for k in reported if k[1] != row["mutex"]}
        elif event == "wait":
            waiting[thread] = row["mutex"]
            # A medium thread may already be running when the waiter blocks;
            # no later start event would reveal that inversion.
            check_inversions(t, sorted(running))

    for thread in sorted(set(releases) | set(responses)):
        stats = ThreadStats(thread=thread, priority=priorities.get(thread))
        rel = releases.get(thread, [])
        stats.activations = len(rel)
        if len(rel) >= 2:
            periods = sorted(b - a for a, b in zip(rel, rel[1:]))
            stats.period_us_min = periods[0]
            stats.period_us_max = periods[-1]
            stats.period_us_mean = sum(periods) / len(periods)
            stats.jitter_us = periods[-1] - periods[0]
        if responses.get(thread):
            stats.response_us_max = max(responses[thread])
            stats.response_us_p95 = _percentile(sorted(responses[thread]), 95)
        stats.deadline_misses = misses.get(thread, 0)
        report.threads.append(stats)
    return report


TRACE_EVENTS = {"release", "start", "finish", "lock", "unlock", "wait"}


def load_trace_csv(path: Path) -> list[dict]:
    rows: list[dict] = []
    # utf-8-sig so a CSV saved by Excel (BOM) loads instead of failing.
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        required = {"time_us", "thread", "event"}
        if reader.fieldnames is None or not required.issubset(
            {c.strip() for c in reader.fieldnames if c}
        ):
            raise ValueError(
                "trace CSV needs columns: time_us,thread,event"
                "[,priority,mutex,deadline_us]"
            )
        for lineno, raw in enumerate(reader, 2):
            row = {k.strip(): (v.strip() if isinstance(v, str) else v)
                   for k, v in raw.items() if k}
            if not any(row.values()):
                continue
            event = (row.get("event") or "").lower()
            if event not in TRACE_EVENTS:
                raise ValueError(
                    f"line {lineno}: unknown event {event!r} "
                    f"(expected one of {sorted(TRACE_EVENTS)})")
            if not row.get("thread"):
                raise ValueError(f"line {lineno}: empty thread name")
            if event in ("lock", "unlock", "wait") and not row.get("mutex"):
                raise ValueError(
                    f"line {lineno}: event {event!r} needs a mutex name")
            try:
                time_us = float(row["time_us"])
                priority = (float(row["priority"])
                            if row.get("priority") else None)
                deadline_us = (float(row["deadline_us"])
                               if row.get("deadline_us") else None)
                # nan/inf parse as floats but poison sorting, statistics
                # and --json output (bare NaN is not valid JSON).
                if not all(math.isfinite(v) for v in
                           (time_us, priority, deadline_us) if v is not None):
                    raise ValueError("non-finite numeric field")
                rows.append({
                    "time_us": time_us,
                    "thread": row["thread"],
                    "event": event,
                    "priority": int(priority) if priority is not None else None,
                    "mutex": row.get("mutex") or "",
                    "deadline_us": deadline_us,
                })
            except (TypeError, ValueError) as exc:
                raise ValueError(f"line {lineno}: bad numeric field ({exc})") from exc
    return rows


# --------------------------------------------------------------------------- #
# elf: binary inspection
# --------------------------------------------------------------------------- #

ELF_MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
                40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V"}


def _pt_interp(data: bytes, bits: int, fmt: str) -> str | None:
    """Read the PT_INTERP program header (the real dynamic-linker path),
    instead of guessing from strings elsewhere in the file."""
    try:
        if bits == 64:
            e_phoff = struct.unpack_from(fmt + "Q", data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(fmt + "HH", data, 54)
        else:
            e_phoff = struct.unpack_from(fmt + "I", data, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(fmt + "HH", data, 42)
        if not e_phoff or not e_phentsize or e_phnum > 1024:
            return None
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(data):
                return None
            p_type = struct.unpack_from(fmt + "I", data, off)[0]
            if p_type != 3:  # PT_INTERP
                continue
            if bits == 64:
                p_offset = struct.unpack_from(fmt + "Q", data, off + 8)[0]
                p_filesz = struct.unpack_from(fmt + "Q", data, off + 32)[0]
            else:
                p_offset = struct.unpack_from(fmt + "I", data, off + 4)[0]
                p_filesz = struct.unpack_from(fmt + "I", data, off + 16)[0]
            raw = data[p_offset:p_offset + p_filesz]
            return raw.split(b"\x00")[0].decode("utf-8", errors="replace") or None
    except struct.error:
        return None
    return None


@dataclass
class ElfInfo:
    path: str
    is_elf: bool
    bits: int | None = None
    endianness: str | None = None
    machine: str | None = None
    elf_type: str | None = None
    interpreter: str | None = None
    qnx_markers: list[str] = field(default_factory=list)
    verdict: str = ""


def inspect_elf(path: Path) -> ElfInfo:
    data = path.read_bytes()
    info = ElfInfo(path=str(path), is_elf=data[:4] == b"\x7fELF")
    if not info.is_elf or len(data) < 20:
        info.verdict = "not an ELF file"
        return info
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        info.verdict = "invalid ELF header (bad class/encoding byte)"
        return info
    info.bits = 64 if data[4] == 2 else 32
    little = data[5] == 1
    info.endianness = "little" if little else "big"
    fmt = "<" if little else ">"
    e_type, e_machine = struct.unpack_from(fmt + "HH", data, 16)
    info.elf_type = {1: "relocatable", 2: "executable", 3: "shared-object"}.get(
        e_type, f"type-{e_type}")
    info.machine = ELF_MACHINES.get(e_machine, f"machine-{e_machine}")

    blob = data.decode("latin-1", errors="ignore")
    info.interpreter = _pt_interp(data, info.bits, fmt)
    if info.interpreter is None:
        # Fallback for files without program headers (e.g. some .o files):
        # heuristic string scan, disclosed as such in the README.
        m = re.search(r"/[^\x00\s]{0,80}ld[^\x00\s]{0,40}\.so[^\x00\s]{0,20}", blob)
        if m:
            info.interpreter = m.group(0)
    for marker in ("QNX", "qnx", "neutrino", "slog2", "libpps", "MsgSend"):
        if marker in blob:
            info.qnx_markers.append(marker)

    if info.interpreter and "ldqnx" in info.interpreter:
        info.verdict = ("interpreter is the QNX dynamic linker (ldqnx); "
                        "consistent with a QNX target binary")
    elif info.interpreter and ("linux" in info.interpreter or "glibc" in blob
                               or "ld-linux" in info.interpreter):
        info.verdict = ("looks like a Linux/glibc binary — it will not run on QNX; "
                        "rebuild with qcc and a -V variant")
    elif info.qnx_markers:
        info.verdict = "contains QNX markers; consistent with a QNX target binary"
    else:
        info.verdict = ("no QNX markers and no Linux interpreter found; "
                        "verify the toolchain that produced this file")
    return info


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _emit(payload: dict, as_json: bool, text: str) -> None:
    print(json.dumps(payload, indent=2) if as_json else text)


def cmd_audit(args: argparse.Namespace) -> int:
    findings = audit_project(Path(args.project))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    lines = [f"QNX Doctor audit — {args.project}",
             f"{counts['error']} error(s), {counts['warning']} warning(s), "
             f"{counts['info']} info", ""]
    for f in findings:
        where = f.path + (f":{f.line}" if f.line else "")
        lines.append(f"[{f.severity.upper():7}] {f.rule} {where} — {f.message}")
        if f.hint:
            lines.append(f"          hint: {f.hint}")
    if not findings:
        lines.append("No findings. Ship it (after testing on the target).")
    _emit({"command": "audit", "project": args.project, "counts": counts,
           "findings": [asdict(f) for f in findings]}, args.json, "\n".join(lines))
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


def cmd_sched(args: argparse.Namespace) -> int:
    report = analyse_trace(load_trace_csv(Path(args.trace)))
    lines = [f"QNX Doctor sched — {args.trace} ({report.events} events)", "",
             f"{'thread':<20} {'prio':>4} {'acts':>5} {'period mean':>12} "
             f"{'jitter':>10} {'resp max':>10} {'misses':>6}"]
    for s in report.threads:
        fmt = lambda v: f"{v:,.0f}" if v is not None else "-"  # noqa: E731
        lines.append(
            f"{s.thread:<20} {s.priority if s.priority is not None else '-':>4} "
            f"{s.activations:>5} {fmt(s.period_us_mean):>12} {fmt(s.jitter_us):>10} "
            f"{fmt(s.response_us_max):>10} {s.deadline_misses:>6}")
    lines.append("")
    if report.inversions:
        lines.append(f"PRIORITY INVERSIONS DETECTED: {len(report.inversions)}")
        for inv in report.inversions:
            lines.append(
                f"  t={inv['time_us']:,.0f}us mutex={inv['mutex']}: "
                f"{inv['waiter']}(p{inv['waiter_priority']}) waits on "
                f"{inv['holder']}(p{inv['holder_priority']}) while "
                f"{inv['running_medium']}(p{inv['medium_priority']}) runs")
        lines.append("  fix: PTHREAD_PRIO_INHERIT / PTHREAD_PRIO_PROTECT on that mutex.")
    else:
        lines.append("No priority inversions detected in this trace.")
    _emit({"command": "sched", "trace": args.trace,
           "threads": [asdict(s) for s in report.threads],
           "inversions": report.inversions, "events": report.events},
          args.json, "\n".join(lines))
    bad = bool(report.inversions) or any(s.deadline_misses for s in report.threads)
    return 1 if bad else 0


def cmd_elf(args: argparse.Namespace) -> int:
    info = inspect_elf(Path(args.binary))
    lines = [f"QNX Doctor elf — {info.path}"]
    if info.is_elf:
        lines += [f"  class: {info.bits}-bit {info.endianness}-endian, "
                  f"{info.machine}, {info.elf_type}",
                  f"  interpreter: {info.interpreter or '(none found)'}",
                  f"  QNX markers: {', '.join(info.qnx_markers) or '(none)'}"]
    lines.append(f"  verdict: {info.verdict}")
    _emit({"command": "elf", **asdict(info)}, args.json, "\n".join(lines))
    # Only a positively QNX-consistent binary passes the CI gate; a Linux
    # binary, a non-ELF file, or an inconclusive file all fail it.
    return 0 if "consistent with a QNX target binary" in info.verdict else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qnx-doctor",
        description="Host-side audit & scheduling analysis for QNX 8.0 projects.")
    parser.add_argument("--version", action="version", version=f"qnx-doctor {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("audit", help="lint a QNX project tree")
    p.add_argument("project")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=SEVERITIES, default="error")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("sched", help="analyse a scheduling trace CSV")
    p.add_argument("trace")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_sched)

    p = sub.add_parser("elf", help="inspect an ELF binary for QNX target fit")
    p.add_argument("binary")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_elf)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"qnx-doctor: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
