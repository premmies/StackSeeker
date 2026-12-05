"""Repeat debugger measurements with reproducible input lengths."""
from pathlib import Path
import subprocess

from debugger import measure


def run_trials(executable, function, buffer, breakpoint, after, workdir,
               lengths, gdb="gdb", prefix=b"", bits=None):
    results = []
    for length in lengths:
        work = Path(workdir) / f"trial_{length}"
        work.mkdir()
        payload = b"A" * length
        input_file = work / "stdin.bin"
        input_file.write_bytes(prefix + payload)
        trial = dict(input_length=length, input_bytes=len(prefix) + length)
        try:
            result, log = measure(executable, function, buffer, breakpoint, work,
                                  gdb, input_file=input_file, after=after, bits=bits)
            (work / "gdb.log").write_text(log, encoding="utf-8")
            trial["measurement"] = result
            verification = result.get("verification", {})
            if result.get("status") != "ok" or verification.get("status") != "ok":
                trial.update(status="inconclusive", error=verification.get(
                    "error", result.get("error", "Verification unavailable")))
            else:
                observed = bytes.fromhex(verification["buffer_after_hex"])
                matches = length <= len(observed) and observed[:length] == payload
                trial["status"] = "full_match" if matches else "not_full_match"
                trial["return_changed"] = verification["return_changed"]
        except (OSError, subprocess.SubprocessError) as exc:
            trial.update(status="inconclusive", error=str(exc))
        results.append(trial)
    matched = [r["input_length"] for r in results if r["status"] == "full_match"]
    return dict(trials=results, largest_tested_full_match=max(matched, default=None),
                note="Full match means the repeated A bytes appear at the array start; "
                     "it does not establish application acceptance or safety. Length excludes prefix. "
                     "Zero length is a vacuous match. Only listed lengths were tested.")
