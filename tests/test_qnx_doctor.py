"""Tests for qnx_doctor. Run: python3 -m unittest discover -s tests -v"""

import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import qnx_doctor as qd  # noqa: E402


def make_project(root: Path, build: str, source: str) -> Path:
    (root / "common.mk").write_text(build)
    (root / "main.c").write_text(source)
    return root


class AuditTests(unittest.TestCase):
    def test_flags_host_compiler_and_linux_header(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(
                Path(td),
                "CC = gcc\nall:\n\tgcc -o app main.c\n",
                "#include <linux/input.h>\nint main(void){printf(\"hi\");}\n",
            )
            rules = {f.rule for f in qd.audit_project(root)}
            self.assertIn("QNX102", rules)  # gcc instead of qcc
            self.assertIn("QNX007", rules)  # linux header
            self.assertIn("QNX001", rules)  # printf

    def test_clean_qnx_project_has_no_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(
                Path(td),
                "ifndef QNX_TARGET\n$(error QNX_TARGET not set)\nendif\n"
                "CC = qcc -Vgcc_ntoaarch64le\nCPU = aarch64le\n",
                "#include <sys/neutrino.h>\n#include <slog2.h>\n"
                "int main(void){slog2f(0,0,0,\"up\");return 0;}\n",
            )
            findings = qd.audit_project(root)
            self.assertEqual([f for f in findings if f.severity == "error"], [])

    def test_prio_none_is_an_error(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(
                Path(td),
                "CC = qcc -Vgcc_ntox86_64\nQNX_TARGET=/x\n",
                "pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_NONE);\n",
            )
            errors = [f for f in qd.audit_project(root) if f.rule == "QNX003"]
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0].severity, "error")

    def test_missing_build_files(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "main.c").write_text("int main(void){return 0;}\n")
            rules = {f.rule for f in qd.audit_project(Path(td))}
            self.assertIn("QNX100", rules)


class SchedTests(unittest.TestCase):
    def rows(self):
        # low(p10) holds m1; high(p30) waits on m1; medium(p20) runs -> inversion.
        return [
            {"time_us": 0, "thread": "low", "event": "release", "priority": 10,
             "mutex": "", "deadline_us": None},
            {"time_us": 10, "thread": "low", "event": "lock", "priority": 10,
             "mutex": "m1", "deadline_us": None},
            {"time_us": 100, "thread": "high", "event": "release", "priority": 30,
             "mutex": "", "deadline_us": 500},
            {"time_us": 110, "thread": "high", "event": "wait", "priority": 30,
             "mutex": "m1", "deadline_us": 500},
            {"time_us": 120, "thread": "med", "event": "start", "priority": 20,
             "mutex": "", "deadline_us": None},
            {"time_us": 900, "thread": "low", "event": "unlock", "priority": 10,
             "mutex": "m1", "deadline_us": None},
            {"time_us": 1000, "thread": "high", "event": "finish", "priority": 30,
             "mutex": "", "deadline_us": 500},
        ]

    def test_detects_priority_inversion_and_deadline_miss(self):
        report = qd.analyse_trace(self.rows())
        self.assertEqual(len(report.inversions), 1)
        inv = report.inversions[0]
        self.assertEqual((inv["holder"], inv["waiter"], inv["running_medium"]),
                         ("low", "high", "med"))
        high = next(s for s in report.threads if s.thread == "high")
        self.assertEqual(high.response_us_max, 900)
        self.assertEqual(high.deadline_misses, 1)

    def test_no_inversion_when_inheritance_keeps_medium_out(self):
        rows = [r for r in self.rows() if r["thread"] != "med"]
        self.assertEqual(qd.analyse_trace(rows).inversions, [])

    def test_period_and_jitter(self):
        rows = [{"time_us": t, "thread": "ctrl", "event": "release",
                 "priority": 25, "mutex": "", "deadline_us": None}
                for t in (0, 10000, 20100, 30000)]
        stats = qd.analyse_trace(rows).threads[0]
        self.assertEqual(stats.activations, 4)
        self.assertEqual(stats.jitter_us, 200)  # periods 10000/10100/9900


class ElfTests(unittest.TestCase):
    def make_elf(self, machine: int, extra: bytes) -> Path:
        header = bytearray(64)
        header[:4] = b"\x7fELF"
        header[4] = 2  # 64-bit
        header[5] = 1  # little-endian
        struct.pack_into("<HH", header, 16, 2, machine)
        fh = tempfile.NamedTemporaryFile(delete=False)
        fh.write(bytes(header) + extra)
        fh.close()
        return Path(fh.name)

    def test_linux_binary_is_flagged(self):
        path = self.make_elf(62, b"/lib64/ld-linux-x86-64.so.2\x00glibc\x00")
        info = qd.inspect_elf(path)
        self.assertEqual(info.machine, "x86_64")
        self.assertIn("will not run on QNX", info.verdict)

    def test_qnx_binary_is_recognised(self):
        path = self.make_elf(183, b"slog2\x00MsgSend\x00QNX\x00")
        info = qd.inspect_elf(path)
        self.assertEqual(info.machine, "AArch64")
        self.assertIn("QNX markers", info.verdict)

    def test_non_elf(self):
        fh = tempfile.NamedTemporaryFile(delete=False)
        fh.write(b"hello")
        fh.close()
        self.assertFalse(qd.inspect_elf(Path(fh.name)).is_elf)


GOOD_BUILD = ("ifndef QNX_TARGET\n$(error QNX_TARGET not set)\nendif\n"
              "CC = qcc -Vgcc_ntoaarch64le\nCPU = aarch64le\n")
GOOD_SRC = ("#include <sys/neutrino.h>\n#include <slog2.h>\n"
            "int main(void){slog2f(0,0,0,\"up\");return 0;}\n")


class AuditPrecisionTests(unittest.TestCase):
    def audit(self, build, source):
        with tempfile.TemporaryDirectory() as td:
            return qd.audit_project(make_project(Path(td), build, source))

    def test_comments_and_strings_do_not_trigger_rules(self):
        src = ('#include <slog2.h>\n'
               'const char *s = "printf( inside a string";\n'
               '/* printf( in a block comment\n   malloc( too */\n'
               '// system("x") in a line comment\n'
               'int main(void){slog2f(0,0,0,"up");return 0;}\n')
        rules = {f.rule for f in self.audit(GOOD_BUILD, src)}
        self.assertNotIn("QNX001", rules)
        self.assertNotIn("QNX006", rules)
        self.assertNotIn("QNX008", rules)

    def test_build_comment_and_variant_on_own_line(self):
        build = ("# do not use gcc here\nCC = qcc\n"
                 "VARIANT = -Vgcc_ntoaarch64le\nQNX_TARGET=/x\nCPU=aarch64le\n")
        rules = {f.rule for f in self.audit(build, GOOD_SRC)}
        self.assertNotIn("QNX102", rules)  # gcc only in a comment
        self.assertNotIn("QNX103", rules)  # -V pinned in the same file

    def test_qcc_without_variant_flagged_even_with_qnx_target(self):
        build = "CC = qcc\nQNX_TARGET=/x\nCPU = aarch64le\n"
        rules = {f.rule for f in self.audit(build, GOOD_SRC)}
        self.assertIn("QNX103", rules)

    def test_fixed_priority_channel_flagged(self):
        src = GOOD_SRC + "int ch = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);\n"
        rules = {f.rule for f in self.audit(GOOD_BUILD, src)}
        self.assertIn("QNX009", rules)

    def test_prio_protect_without_ceiling_flagged(self):
        src = GOOD_SRC + "pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_PROTECT);\n"
        self.assertIn("QNX010", {f.rule for f in self.audit(GOOD_BUILD, src)})
        src2 = src + "pthread_mutexattr_setprioceiling(&a, 30);\n"
        self.assertNotIn("QNX010", {f.rule for f in self.audit(GOOD_BUILD, src2)})

    def test_pthread_create_note_suppressed_when_priority_set(self):
        src = GOOD_SRC + "pthread_create(&t, NULL, fn, NULL);\n"
        self.assertIn("QNX004", {f.rule for f in self.audit(GOOD_BUILD, src)})
        src2 = src + "struct sched_param sp; pthread_attr_setschedparam(&at, &sp);\n"
        self.assertNotIn("QNX004", {f.rule for f in self.audit(GOOD_BUILD, src2)})


class SchedRobustnessTests(unittest.TestCase):
    def test_repeated_medium_start_reported_once(self):
        rows = [
            {"time_us": t, "thread": th, "event": ev, "priority": p,
             "mutex": mx, "deadline_us": None}
            for t, th, ev, p, mx in [
                (0, "low", "lock", 10, "m"), (10, "high", "wait", 30, "m"),
                (20, "med", "start", 20, ""), (30, "med", "start", 20, ""),
                (40, "med", "start", 20, "")]
        ]
        self.assertEqual(len(qd.analyse_trace(rows).inversions), 1)

    def test_medium_already_running_when_waiter_blocks(self):
        # The medium thread starts BEFORE the high thread waits, so no
        # start event follows the wait; the inversion must still be named
        # exactly once, at the moment the waiter blocks.
        rows = [
            {"time_us": t, "thread": th, "event": ev, "priority": p,
             "mutex": mx, "deadline_us": None}
            for t, th, ev, p, mx in [
                (0, "low", "lock", 10, "m"), (10, "med", "start", 20, ""),
                (20, "high", "wait", 30, "m"), (30, "med", "start", 20, "")]
        ]
        inv = qd.analyse_trace(rows).inversions
        self.assertEqual(len(inv), 1)
        self.assertEqual(inv[0]["time_us"], 20)
        self.assertEqual(inv[0]["running_medium"], "med")
        self.assertEqual(inv[0]["holder"], "low")
        self.assertEqual(inv[0]["waiter"], "high")

    def test_no_inversion_when_running_thread_is_not_medium(self):
        # A running thread at/above the waiter (or at/below the holder)
        # is not a priority inversion.
        for running_prio in (10, 30, 40):
            rows = [
                {"time_us": t, "thread": th, "event": ev, "priority": p,
                 "mutex": mx, "deadline_us": None}
                for t, th, ev, p, mx in [
                    (0, "low", "lock", 10, "m"),
                    (10, "other", "start", running_prio, ""),
                    (20, "high", "wait", 30, "m")]
            ]
            self.assertEqual(qd.analyse_trace(rows).inversions, [])

    def test_unlock_clears_stale_wait(self):
        rows = [
            {"time_us": t, "thread": th, "event": ev, "priority": p,
             "mutex": mx, "deadline_us": None}
            for t, th, ev, p, mx in [
                (0, "low", "lock", 10, "m"), (10, "high", "wait", 30, "m"),
                (20, "low", "unlock", 10, "m"), (30, "low", "lock", 10, "m"),
                (40, "med", "start", 20, "")]
        ]
        self.assertEqual(qd.analyse_trace(rows).inversions, [])

    def test_inversion_when_holder_locks_after_waiter_blocks(self):
        # Medium already running and waiter already blocked when the low
        # holder locks: no start/wait event follows, so the lock itself
        # must trigger the inversion check.
        rows = [
            {"time_us": t, "thread": th, "event": ev, "priority": p,
             "mutex": mx, "deadline_us": None}
            for t, th, ev, p, mx in [
                (0, "med", "start", 20, ""), (10, "high", "wait", 30, "m"),
                (20, "low", "lock", 10, "m")]
        ]
        inv = qd.analyse_trace(rows).inversions
        self.assertEqual(len(inv), 1)
        self.assertEqual(inv[0]["time_us"], 20)
        self.assertEqual(inv[0]["holder"], "low")
        self.assertEqual(inv[0]["waiter"], "high")
        self.assertEqual(inv[0]["running_medium"], "med")

    def test_phantom_unlock_does_not_erase_wait(self):
        # An unlock of a mutex nobody holds must not clear a real wait.
        rows = [
            {"time_us": t, "thread": th, "event": ev, "priority": p,
             "mutex": mx, "deadline_us": None}
            for t, th, ev, p, mx in [
                (0, "high", "wait", 30, "m"), (5, "x", "unlock", 15, "m"),
                (10, "low", "lock", 10, "m"), (20, "med", "start", 20, "")]
        ]
        self.assertEqual(len(qd.analyse_trace(rows).inversions), 1)

    def test_csv_rejects_nonfinite_and_zero_deadline_counts(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.csv"
            for bad in ("nan,a,release,10,\n", "0,a,release,inf,\n",
                        "0,a,release,10,inf\n"):
                p.write_text("time_us,thread,event,priority,deadline_us\n" + bad)
                with self.assertRaises(ValueError):
                    qd.load_trace_csv(p)
        rows = [
            {"time_us": 0, "thread": "a", "event": "release", "priority": 10,
             "mutex": "", "deadline_us": 0},
            {"time_us": 50, "thread": "a", "event": "finish", "priority": 10,
             "mutex": "", "deadline_us": None},
        ]
        self.assertEqual(qd.analyse_trace(rows).threads[0].deadline_misses, 1)

    def test_response_p95(self):
        rows = []
        for i in range(20):
            rows.append({"time_us": i * 1000, "thread": "c", "event": "release",
                         "priority": 10, "mutex": "", "deadline_us": None})
            rows.append({"time_us": i * 1000 + (i + 1) * 10, "thread": "c",
                         "event": "finish", "priority": 10, "mutex": "",
                         "deadline_us": None})
        stats = qd.analyse_trace(rows).threads[0]
        self.assertEqual(stats.response_us_max, 200)
        self.assertEqual(stats.response_us_p95, 190)

    def test_csv_bom_and_validation(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.csv"
            p.write_bytes(b"\xef\xbb\xbftime_us,thread,event,priority\n"
                          b"0,a,release,10.0\n")
            rows = qd.load_trace_csv(p)
            self.assertEqual(rows[0]["priority"], 10)
            p.write_text("time_us,thread,event\n0,a,strat\n")
            with self.assertRaises(ValueError):
                qd.load_trace_csv(p)
            p.write_text("time_us,thread,event,mutex\n0,a,lock,\n")
            with self.assertRaises(ValueError):
                qd.load_trace_csv(p)


class ElfRobustnessTests(unittest.TestCase):
    def test_pt_interp_and_ldqnx(self):
        # Minimal 64-bit ELF with one PT_INTERP program header.
        interp = b"/usr/lib/ldqnx-64.so.2\x00"
        header = bytearray(64)
        header[:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        struct.pack_into("<HH", header, 16, 2, 183)
        struct.pack_into("<Q", header, 32, 64)       # e_phoff
        struct.pack_into("<HH", header, 54, 56, 1)   # e_phentsize, e_phnum
        phdr = bytearray(56)
        struct.pack_into("<I", phdr, 0, 3)           # PT_INTERP
        struct.pack_into("<Q", phdr, 8, 64 + 56)     # p_offset
        struct.pack_into("<Q", phdr, 32, len(interp))  # p_filesz
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "app"
            p.write_bytes(bytes(header) + bytes(phdr) + interp)
            info = qd.inspect_elf(p)
            self.assertEqual(info.interpreter, "/usr/lib/ldqnx-64.so.2")
            self.assertIn("consistent with a QNX", info.verdict)

    def test_invalid_elf_class(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x"
            p.write_bytes(b"\x7fELF" + bytes([9, 9]) + b"\x00" * 32)
            self.assertIn("invalid ELF", qd.inspect_elf(p).verdict)


class CliAndExampleTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = qd.main(argv)
        return code, buf.getvalue()

    def test_example_project_exact_findings(self):
        findings = qd.audit_project(self.ROOT / "examples" / "sample-qnx-project")
        self.assertEqual([(f.rule, f.path, f.line) for f in findings],
                         [("QNX003", "main.c", 15), ("QNX001", "main.c", 19)])

    def test_example_trace_exact_inversion(self):
        report = qd.analyse_trace(
            qd.load_trace_csv(self.ROOT / "examples" / "trace.csv"))
        self.assertEqual(len(report.inversions), 1)
        inv = report.inversions[0]
        self.assertEqual((inv["holder"], inv["waiter"], inv["running_medium"]),
                         ("logger", "control", "telemetry"))
        control = next(s for s in report.threads if s.thread == "control")
        self.assertEqual((control.deadline_misses, control.jitter_us), (1, 100))

    def test_cli_exit_codes_and_json(self):
        code, out = self.run_cli(
            ["audit", str(self.ROOT / "examples" / "sample-qnx-project"), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["counts"]["error"], 1)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "notelf"
            p.write_text("hello")
            code, _ = self.run_cli(["elf", str(p)])
            self.assertEqual(code, 1)  # non-ELF must fail the CI gate


if __name__ == "__main__":
    unittest.main()
