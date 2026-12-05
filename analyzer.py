"""CLI for controlled 32-bit and 64-bit GCC x86 stack-layout experiments."""
import argparse
from datetime import datetime, timezone
from itertools import product
import os
from pathlib import Path
import shutil
import subprocess
import sys

from compiler import build, version
from debugger import measure
from report import write_report
from trials import run_trials


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=["32", "64", "both"], default="32",
                        help="target x86 architecture: 32, 64, or both (default: 32)")
    parser.add_argument("--source", type=Path, default=root / "examples/sample.c")
    parser.add_argument("--function", default="count_vowels")
    parser.add_argument("--buffer", default="buffer", help="local array variable name")
    parser.add_argument("--break-at", help="optional GDB location, e.g. sample.c:15")
    parser.add_argument("--input", type=Path, help="file supplied as the target program's standard input")
    parser.add_argument("--after", help="verify memory at this breakpoint after input/copy, in the same function")
    parser.add_argument("--trial-lengths", type=int, nargs=3, metavar=("MIN", "MAX", "STEP"),
                        help="test repeated-A input lengths, inclusive range; requires --after")
    parser.add_argument("--sizes", type=int, nargs="+", default=[8, 16, 24, 32, 64])
    parser.add_argument("--opts", choices=["O0", "O1", "O2"], nargs="+", default=["O0", "O1", "O2"])
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--gdb", default="gdb")
    parser.add_argument("--output", type=Path, default=root / "results")
    args = parser.parse_args()
    target_bits = [32, 64] if args.arch == "both" else [int(args.arch)]
    architectures = {32: "i386", 64: "x86_64"}
    if args.trial_lengths is not None:
        low, high, step = args.trial_lengths
        if not args.after:
            parser.error("--trial-lengths requires --after")
        if not (0 <= low <= high <= 65536) or step < 1:
            parser.error("Trial range requires 0 <= MIN <= MAX <= 65536 and STEP >= 1")
        if len(range(low, high + 1, step)) > 256:
            parser.error("At most 256 input-length trials per configuration are supported")
    if os.name == "nt":
        parser.error("Run inside Linux/WSL: wsl -d Ubuntu -- python3 analyzer.py")
    for tool in (args.cc, args.gdb):
        if not shutil.which(tool):
            parser.error(f"Missing {tool}. On Ubuntu: sudo apt install gcc-multilib gdb")
    if not args.source.is_file():
        parser.error(f"Source not found: {args.source}")
    if args.input is not None and not args.input.is_file():
        parser.error(f"Input file not found: {args.input}")
    if any(size < 2 or size > 1048576 for size in args.sizes):
        parser.error("Buffer sizes must be between 2 and 1048576")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = args.output.resolve() / run_id
    builds = root / "build" / run_id
    output.mkdir(parents=True)
    builds.mkdir(parents=True)
    results = []
    try:
        metadata = {"compiler": version(args.cc), "source": str(args.source.resolve()),
                    "function": args.function, "buffer": args.buffer,
                    "breakpoint": args.break_at or args.function, "timestamp_utc": run_id,
                    "after_breakpoint": args.after,
                    "trial_lengths": args.trial_lengths,
                    "architecture": "both" if args.arch == "both" else architectures[target_bits[0]],
                    "architectures": [architectures[bits] for bits in target_bits],
                    "input": str(args.input.resolve()) if args.input else "EOF (/dev/null)"}
        shutil.copyfile(args.source, output / "source.c")
        input_snapshot = None
        if args.input is not None:
            input_snapshot = output / "stdin.bin"
            shutil.copyfile(args.input, input_snapshot)
            metadata["input_snapshot"] = "stdin.bin"
        for bits, size, opt in product(target_bits, args.sizes, args.opts):
            architecture = architectures[bits]
            name = f"{architecture}_buffer{size}_{opt}"
            work = builds / name
            work.mkdir()
            row = {"architecture": architecture, "bits": bits,
                   "return_address_bytes": bits // 8, "buffer_size": size, "optimization": opt}
            try:
                command, code, log = build(args.source.resolve(), work / "target", size, opt, args.cc, bits=bits)
                row["command"] = command
                (output / f"{name}.compile.log").write_text(log, encoding="utf-8")
                if code:
                    row.update(status="compile_error", error=log.strip())
                else:
                    measurement, debug_log = measure(work / "target", args.function,
                        args.buffer, args.break_at, work, args.gdb,
                        input_file=input_snapshot, after=args.after, bits=bits)
                    row.update(measurement)
                    verification = row.get("verification", {})
                    row["verification_status"] = verification.get("status", "not_requested")
                    row["return_changed"] = verification.get("return_changed", "")
                    (output / f"{name}.gdb.log").write_text(debug_log, encoding="utf-8")
                    if args.trial_lengths is not None:
                        low, high, step = args.trial_lengths
                        row["length_trials"] = run_trials(work / "target", args.function,
                            args.buffer, args.break_at, args.after, work,
                            range(low, high + 1, step), args.gdb,
                            prefix=input_snapshot.read_bytes() if input_snapshot else b"", bits=bits)
                        row["largest_tested_full_match"] = row["length_trials"]["largest_tested_full_match"]
                        row["trial_failures"] = sum(t["status"] == "inconclusive"
                            for t in row["length_trials"]["trials"])
                        print(f'  Length trials: largest full match={row["largest_tested_full_match"]}; '
                              f'inconclusive={row["trial_failures"]}')
            except (OSError, subprocess.SubprocessError) as exc:
                row.update(status="error", error=str(exc))
            results.append(row)
            print(f'{bits}-bit  {size:6} bytes  {opt}  {row["status"]:15} '
                  + (f'offset={row["offset"]}' if row["status"] == "ok" else row.get("error", "").split("\n")[0]))
            if "verification" in row:
                detail = row["verification"]
                print("  Verification: " + (f'return slot changed={detail["return_changed"]}'
                      if detail["status"] == "ok" else detail.get("error", detail["status"])))
        write_report(output, results, metadata)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Environment error: {exc}", file=sys.stderr)
        return 2
    print(f"Report: {output / 'report.html'}")
    if any(row["status"] == "compile_error" and row["bits"] == 32 for row in results):
        print("For missing 32-bit headers/libraries on Ubuntu: sudo apt install gcc-multilib")
    return 0 if all(row["status"] == "ok" and row.get("verification_status") != "unsupported"
                    and not row.get("trial_failures")
                    for row in results) else 1


if __name__ == "__main__":
    sys.exit(main())
