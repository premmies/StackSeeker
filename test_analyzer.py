"""Integration checks for i386 and x86-64, including freestanding fixtures."""
import csv
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import analyzer
from debugger import measure
from report import write_report
from trials import run_trials


HAS_TOOLCHAIN = os.name != "nt" and shutil.which("gcc") and shutil.which("gdb")

# Real Linux syscalls let the debugger fixtures run without multilib libc.
SYSCALLS = r'''
static long read_stdin(char *buffer, unsigned long count) {
    long received;
#if defined(__x86_64__)
    __asm__ volatile ("syscall" : "=a"(received)
        : "0"(0), "D"(0), "S"(buffer), "d"(count) : "rcx", "r11", "memory");
#else
    __asm__ volatile ("int $0x80" : "=a"(received)
        : "0"(3), "b"(0), "c"(buffer), "d"(count) : "memory");
#endif
    return received;
}
__attribute__((noreturn)) static void exit_program(void) {
#if defined(__x86_64__)
    __asm__ volatile ("syscall" : : "a"(60), "D"(0) : "rcx", "r11", "memory");
#else
    __asm__ volatile ("int $0x80" : : "a"(1), "b"(0) : "memory");
#endif
    __builtin_unreachable();
}
'''


class LengthTrialTests(unittest.TestCase):
    def test_matches_truncation_and_timeout_are_distinct(self):
        def fake_measure(*args, input_file, **kwargs):
            raw = input_file.read_bytes()
            self.assertTrue(raw.startswith(b"1\n"))
            payload = raw[2:]
            if len(payload) == 5:
                raise subprocess.TimeoutExpired("gdb", 30)
            return {"status": "ok", "verification": {
                "status": "ok", "buffer_after_hex": (payload[:3] + b"\0").hex(),
                "return_changed": False}}, "log"

        with tempfile.TemporaryDirectory() as directory, patch("trials.measure", side_effect=fake_measure):
            result = run_trials("target", "f", "buffer", "before", "after",
                                directory, [2, 3, 4, 5], prefix=b"1\n")
            self.assertEqual([r["status"] for r in result["trials"]],
                             ["full_match", "full_match", "not_full_match", "inconclusive"])
            self.assertEqual(result["largest_tested_full_match"], 3)
            self.assertEqual((Path(directory) / "trial_4/stdin.bin").read_bytes(), b"1\nAAAA")


@unittest.skipUnless(HAS_TOOLCHAIN, "Requires Linux GCC and GDB")
class MeasurementTests(unittest.TestCase):
    bits = 32

    def test_input_verification_terminator_decoder_and_return_slot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "behavior.c"
            source.write_text(SYSCALLS + '''
static char input[128];
__attribute__((noinline)) void fill(char *p) {
    for (int i=0; i<16; ++i) p[i]=(char)0xCC;
}
__attribute__((noinline)) void copy_input(char *p) {
    int n = (int)read_stdin(input, 96);
    if (n < 0) return;
#if MODE == 1
    if (n > 15) n=15;
    for (int i=0; i<n; ++i) p[i]=input[i];
    p[n]=0;
#elif MODE == 2
    /* Fixture accepts hex digits 0-9 for a known decoding test. */
    int count=n/2;
    if (count > 16) count=16;
    for (int i=0; i<count; ++i)
        p[i]=(input[2*i]-'0')*16+(input[2*i+1]-'0');
#else
    /* Deliberately unchecked fixture, stopped before returning. */
    for (int i=0; i<n; ++i) p[i]=input[i];
#endif
}
__attribute__((noinline)) void target(void) {
    char buffer[16];
    fill(buffer);
    __asm__ volatile (".global before_copy\\nbefore_copy:" : : : "memory");
    copy_input(buffer);
    __asm__ volatile (".global after_copy\\nafter_copy:" : : : "memory");
    __asm__ volatile ("" : : "r"(buffer) : "memory");
}
void _start(void) {
    target();
    exit_program();
}
''', encoding="utf-8")
            for mode in (1, 2, 3):
                executable = root / f"behavior{mode}"
                subprocess.run(["gcc", f"-m{self.bits}", "-nostdlib", "-g", "-O0",
                    "-fno-omit-frame-pointer", "-fno-pie", "-no-pie", f"-DMODE={mode}",
                    str(source), "-o", str(executable)], check=True, capture_output=True)
                baseline, log = measure(executable, "target", "buffer", "*before_copy", root)
                self.assertEqual(baseline["status"], "ok", log)
                width = self.bits // 8
                payload = b"hello" if mode == 1 else b"4142" if mode == 2 else b"A" * (baseline["offset"] + width)
                input_file = root / "input.bin"
                input_file.write_bytes(payload)
                result, log = measure(executable, "target", "buffer", "*before_copy",
                    root, input_file=input_file, after="*after_copy")
                self.assertEqual(result["status"], "ok", log)
                verified = result["verification"]
                self.assertEqual(verified["status"], "ok", log)
                self.assertEqual(verified["return_changed"], mode == 3)
                self.assertEqual(verified["snapshot_bytes"], result["offset"] + width)
                self.assertEqual(len(bytes.fromhex(verified["return_before_hex"])), width)
                if mode == 1:
                    self.assertEqual(bytes.fromhex(verified["buffer_after_hex"])[:6], b"hello\x00")
                    self.assertIn(5, verified["changed_to_zero_offsets"])
                elif mode == 2:
                    self.assertTrue(verified["buffer_after_hex"].startswith("41 42"))
                    self.assertFalse(verified["input_prefix_matches_array"])
                else:
                    self.assertEqual(bytes.fromhex(verified["return_after_hex"]), b"A" * width)
                report_row = dict(result, buffer_size=16, optimization="O0",
                                  verification_status=verified["status"],
                                  return_changed=verified["return_changed"])
                write_report(root, [report_row], {"mode": mode})
                self.assertIn("Input behavior verification", (root / "report.html").read_text())
                self.assertIn("verification_status,return_changed", (root / "results.csv").read_text())
                self.assertEqual(json.loads((root / "results.json").read_text())["results"][0]
                                 ["verification"]["return_changed"], mode == 3)
                if mode == 3 and self.bits == 64:
                    # Changing only byte 8 must also be detected, not just the low 4 bytes.
                    original = bytes.fromhex(verified["return_before_hex"])
                    upper_only = original[:-1] + bytes([original[-1] ^ 1])
                    input_file.write_bytes(b"A" * baseline["offset"] + upper_only)
                    upper, log = measure(executable, "target", "buffer", "*before_copy",
                                         root, input_file=input_file, after="*after_copy")
                    self.assertEqual(upper["verification"]["status"], "ok", log)
                    self.assertEqual(upper["verification"]["return_after_hex"], upper_only.hex(" "))
                    self.assertTrue(upper["verification"]["return_changed"])
            failed, log = measure(executable, "target", "buffer", "*before_copy",
                                  root, after="nonexistent_location")
            self.assertEqual(failed["status"], "ok", log)
            self.assertEqual(failed["verification"]["status"], "unsupported")

    def test_rejects_missing_or_unexecuted_frame_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "frame.c"
            source.write_text(SYSCALLS + '''
__attribute__((noinline)) void target(void) {
    char buffer[16];
    __asm__ volatile ("" : : "r"(buffer) : "memory");
}
void _start(void) {
    target();
    exit_program();
}
''', encoding="utf-8")
            for flag in ("-fomit-frame-pointer", "-fno-omit-frame-pointer"):
                executable = root / "target"
                subprocess.run(["gcc", f"-m{self.bits}", "-nostdlib", "-g", "-O2", flag,
                    "-fno-pie", "-no-pie", str(source), "-o", str(executable)],
                    check=True, capture_output=True)
                # At function entry, even a present prologue has not executed.
                location = "*target" if flag == "-fno-omit-frame-pointer" else None
                result, log = measure(executable, "target", "buffer", location, root)
                self.assertEqual(result["status"], "unsupported", log)
                self.assertIn("Cannot verify standard", result["error"])

    def test_input_reaches_menu_function(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "menu.c"
            source.write_text(SYSCALLS + '''
__attribute__((noinline)) void target(void) {
    char buffer[16];
    __asm__ volatile ("" : : "r"(buffer) : "memory");
}
void _start(void) {
    char choice = 0;
    long received = read_stdin(&choice, 1);
    if (received == 1 && choice == '1') target();
    exit_program();
}
''', encoding="utf-8")
            executable = root / "menu"
            subprocess.run(["gcc", f"-m{self.bits}", "-nostdlib", "-g", "-O0",
                "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
                str(source), "-o", str(executable)], check=True, capture_output=True)
            missing, _ = measure(executable, "target", "buffer", None, root)
            self.assertEqual(missing["status"], "unsupported")
            # Exercise shell metacharacters and spaces in the input filename.
            input_file = root / "menu ' choice; $input.txt"
            input_file.write_bytes(b"1\n")
            for _ in range(2):
                result, log = measure(executable, "target", "buffer", None,
                                      root, input_file=input_file)
                self.assertEqual(result["status"], "ok", log)
                self.assertEqual(result["buffer_bytes"], 16)

    def test_live_layout_and_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.c"
            source.write_text(SYSCALLS + '''
__attribute__((noinline)) void target(void) {
    char buffer[SIZE];
    __asm__ volatile ("" : : "r"(buffer) : "memory");
}
void _start(void) {
    target();
    exit_program();
}
''', encoding="utf-8")
            results = []
            for size, opt in [(8, "O0"), (32, "O0"), (16, "O2")]:
                executable = root / f"target{size}"
                subprocess.run(["gcc", f"-m{self.bits}", "-nostdlib", "-g", "-" + opt,
                    "-fcf-protection=branch",
                    "-fno-omit-frame-pointer", "-fno-pie", "-no-pie", f"-DSIZE={size}",
                    str(source), "-o", str(executable)], check=True, capture_output=True)
                result, log = measure(executable, "target", "buffer", None, root)
                self.assertEqual(result["status"], "ok", log)
                self.assertEqual(result["buffer_bytes"], size)
                self.assertEqual(result["bits"], self.bits)
                self.assertEqual(result["architecture"], "i386" if self.bits == 32 else "x86_64")
                self.assertEqual(result["frame_register"], "ebp" if self.bits == 32 else "rbp")
                self.assertEqual(result["return_address_bytes"], self.bits // 8)
                self.assertEqual(result["return_slot"], result["frame_pointer"] + self.bits // 8)
                self.assertGreaterEqual(result["offset"], size + self.bits // 8)
                results.append(dict(result, buffer_size=size, optimization=opt))
            bad, _ = measure(executable, "target", "nonexistent", None, root)
            self.assertEqual(bad["status"], "unsupported")
            wrong, _ = measure(executable, "target", "buffer", None, root,
                               bits=64 if self.bits == 32 else 32)
            self.assertEqual(wrong["status"], "unsupported")
            self.assertIn("does not match", wrong["error"])
            write_report(root, results, {"compiler": "integration test"})
            self.assertEqual(len(json.loads((root / "results.json").read_text())["results"]), 3)
            document = (root / "report.html").read_text()
            self.assertIn(f"Return address: {self.bits // 8} bytes", document)
            self.assertIn(f'0x{results[0]["buffer_address"]:0{self.bits // 4}x}', document)


class Measurement64Tests(MeasurementTests):
    bits = 64


@unittest.skipUnless(HAS_TOOLCHAIN, "Requires Linux GCC and GDB")
class CommandLineTests(unittest.TestCase):
    def test_architecture_choices_and_length_trials(self):
        source = Path(__file__).resolve().parent / "examples" / "verify_input.c"
        for choice, expected in [(None, [32]), ("32", [32]), ("64", [64]), ("both", [32, 64])]:
            with self.subTest(architecture=choice), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                arguments = ["analyzer.py", "--source", str(source), "--function", "inspect_input",
                             "--break-at", "*input_before", "--after", "*input_after",
                             "--sizes", "16", "--opts", "O0", "--trial-lengths", "14", "16", "1",
                             "--output", str(root / "results")]
                if choice is not None:
                    arguments += ["--arch", choice]
                output = io.StringIO()
                with patch.object(sys, "argv", arguments), patch.object(analyzer, "__file__", str(root / "analyzer.py")), redirect_stdout(output):
                    code = analyzer.main()
                self.assertEqual(code, 0, output.getvalue())
                report_dir, = (root / "results").iterdir()
                data = json.loads((report_dir / "results.json").read_text())
                self.assertEqual([row["bits"] for row in data["results"]], expected)
                self.assertEqual(data["metadata"]["architectures"],
                                 ["i386" if bits == 32 else "x86_64" for bits in expected])
                document = (report_dir / "report.html").read_text()
                with (report_dir / "results.csv").open(newline="") as stream:
                    csv_rows = list(csv.DictReader(stream))
                self.assertEqual([int(row["bits"]) for row in csv_rows], expected)
                for row in data["results"]:
                    bits = row["bits"]
                    self.assertIn(f"-m{bits}", row["command"])
                    self.assertIn(f"{bits}-bit / 16 bytes / O0", document)
                    self.assertIn(f"Return address: {bits // 8} bytes", document)
                    self.assertEqual(row["verification_status"], "ok")
                    self.assertEqual(row["largest_tested_full_match"], 15)
                    self.assertEqual(row["trial_failures"], 0)
                    self.assertEqual([t["status"] for t in row["length_trials"]["trials"]],
                                     ["full_match", "full_match", "not_full_match"])
                    self.assertTrue((report_dir / f'{row["architecture"]}_buffer16_O0.gdb.log').is_file())
                    for trial in row["length_trials"]["trials"]:
                        self.assertEqual(trial["measurement"]["bits"], bits)


if __name__ == "__main__":
    unittest.main()
