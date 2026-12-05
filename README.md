# StackSeeker

Automated stack-layout experiments for GCC and Linux/WSL on 32-bit x86 (i386)
and 64-bit x86 (x86-64).
Python compiles a matrix of configurations, uses GDB to measure a local array's
address relative to the saved return-address slot, and exports CSV, JSON, and
an offline HTML report. No Python packages are required.

Download [the example HTML report](examples/report.html) and open it in your
browser. It shows 32-bit and 64-bit runs of the bounded-read example with a
16-byte buffer and input lengths of 14, 15, and 16 bytes, including address ranges
for each trial. It is a small sample of the output.

## Report preview: input lengths 14–16

This example uses a 16-byte buffer with `--arch both --opts O0 --trial-lengths 14 16 1`.
The function shown below copies a fixed 30-character string and does not read
stdin, so the generated 14–16-byte inputs are not consumed. The report shows
"Not a full match" for these trials.

**Function used in this run**

![C source showing vulnerable_function, its 16-byte buffer, and the fixed string copied by strcpy](docs/images/vulnerable-function.png)

**Full HTML report** — includes both architectures and all six input-length trials.
Click the image to view it at full size.

[![Full StackSeeker report showing start and end addresses for input lengths 14, 15, and 16 on 32-bit and 64-bit builds](docs/images/report-input-lengths-14-16.png)](docs/images/report-input-lengths-14-16.png)

## Setup and run

Inside Ubuntu/WSL:

```sh
sudo apt update
sudo apt install gcc-multilib gdb python3
python3 analyzer.py
```

From PowerShell in this project directory, after installing the dependencies:

```powershell
wsl -d Ubuntu -- python3 analyzer.py
```

Choose the target architecture with `--arch 32`, `--arch 64`, or `--arch both`:

```powershell
wsl -d Ubuntu -- python3 analyzer.py --arch 32
wsl -d Ubuntu -- python3 analyzer.py --arch 64
wsl -d Ubuntu -- python3 analyzer.py --arch both
```

For a small first comparison, use
`wsl -d Ubuntu -- python3 analyzer.py --arch both --sizes 16 --opts O0`.

Inside Linux/WSL, use the same arguments with `python3 analyzer.py`.
The default remains `--arch 32` and builds 15 configurations: buffer sizes
8, 16, 24, 32, 64 and optimization levels O0, O1, O2. `--arch both` builds 30
configurations and puts both architectures in one report. Every configuration,
build directory, and log is labeled with its architecture, so outputs stay distinct.
Each run gets its own folder in build/ and
results/. Open results/<run>/report.html in your browser. The same folder holds
results.csv, results.json, a source snapshot, compiler logs, and GDB logs.
JSON includes the exact compiler command for each configuration. JSON and CSV
record the architecture, bitness, and return-address width; HTML uses the matching
address width and four-byte or eight-byte return-slot diagrams.
For 64-bit-only use, Ubuntu's `gcc gdb python3` packages are sufficient;
32-bit builds also need `gcc-multilib` and its 32-bit headers/libraries.

## Customize

```sh
python3 analyzer.py --sizes 16 32 --opts O0 O2
python3 analyzer.py --arch both --sizes 16 32 --opts O0 O2
python3 analyzer.py --source examples/sample.c --function count_vowels --buffer buffer
python3 analyzer.py --source my_program.c --function my_function --buffer local_array --break-at my_program.c:25 --sizes 16 --opts O0
python3 analyzer.py --source examples/menu.c --function process_message --input examples/menu_input.txt --sizes 16 --opts O0
```

Custom sources must be self-contained C translation units with a main function
that reaches the selected function. BUFFER_SIZE controls the sample's array;
custom code must use that macro if you want the size sweep to affect it.
The requested size and actual measured array size are recorded separately.
Targets run with EOF as stdin by default. Use `--input input.txt` to supply
standard input from a file, including menu choices needed to reach a function.
The file is replayed from the beginning for every configuration and copied as
stdin.bin into the results directory for reproducibility. This is recorded
input, not a live interactive session. When it runs out, the target receives EOF.
Paths containing spaces are supported. Programs needing command-line arguments,
extra source files, or extra link libraries are not supported in this version.
A breakpoint can select a specific source line while the array is in scope.
Only analyze programs you intend to execute: the analyzer runs their code.

## Measurement

### Optional input-behavior verification

Supply `--after LOCATION` to take a second memory snapshot after the input or
copy operation, before the selected function returns. Use `--break-at LOCATION`
to select a point before that operation, after frame setup and preferably after
buffer initialization. Both stops must belong to the same function invocation.
For a runnable bounded-read example, use:

```sh
python3 analyzer.py --source examples/verify_input.c --function inspect_input --break-at '*input_before' --after '*input_after' --input examples/verify_input.txt --sizes 16 --opts O0
```

Add `--arch 64` for a 64-bit run, or `--arch both` to verify both architectures.

The sample has named assembly labels to make these stopping points explicit.
For your own source, choose source-line breakpoints immediately before and
after the operation instead. Start with O0: optimization may merge or move source
locations. The before breakpoint must satisfy the conservative frame checks.
The after breakpoint must be before frame teardown and keep the original frame
pointer (EBP for 32-bit targets, RBP for 64-bit targets).

HTML and JSON show before/after array bytes, bytes through the saved return
slot, changed offsets, changed bytes outside the array, zero-byte positions,
and whether any return-slot bytes changed (four bytes on i386, eight on x86-64).
CSV includes verification
status and the return-slot-change flag. The supplied file's prefix is shown
for comparison; it is the start of the whole input file, not necessarily the
part consumed by the selected operation (for example, after menu input).

### Try a range of input lengths

```sh
python3 analyzer.py --arch both --source examples/verify_input.c --function inspect_input --break-at '*input_before' --after '*input_after' --sizes 16 --opts O0 --trial-lengths 0 20 1
```

The three numbers are minimum, maximum (inclusive), and step. Each trial starts
a fresh GDB process with that many `A` bytes as stdin, with EOF and no appended
newline. The example stores all bytes through length 15; longer inputs are
truncated by `fgets`. JSON and HTML list every trial and the largest tested full
match. HTML gives each trial its own card with start and inclusive end addresses
for the calculated input span, array, other stack space, and return-address slot.
The input span uses that trial's array address and generated length, excluding
any fixed stdin prefix and terminator; actual copied bytes may differ.
Empty ranges have no start or end address, and failed measurements show addresses
as unavailable. CSV includes the largest full-match length and the count of inconclusive trials.
Trial stdin files and GDB logs remain under the configuration's build directory.
With `--input`, that file becomes a fixed prefix (for example menu choices),
followed by the generated bytes. Length counts only generated bytes.

A full match means the generated bytes appear at the start of the array after
the operation. It does not prove application acceptance, absence of other writes,
or safety. Zero length matches vacuously. Decoding or transformation can produce
a non-match. Crashes, timeouts, and missing breakpoints are inconclusive, and
make the CLI exit nonzero. All requested lengths are tested; results need not
be monotonic. Limits are 256 trials per configuration and 65536 bytes per length.
Use a small range and one configuration first.

Single-input verification observes one execution; it does not automatically identify a decoder,
infer the minimum input length, or attribute changes to a particular write.
A new zero is consistent with a terminator but does not establish its cause.
An unchanged byte can still have been overwritten with the same value.
Ordinary local-variable updates may change bytes outside the selected array.
Crashes, early exits and an unreached after breakpoint are verification failures,
not evidence that the return slot was changed. Snapshots are limited to 64 KiB.
The target is stopped after inspection, without continuing through its return.
Only use this mode with programs you intend to execute under the debugger.

If layout measurement succeeds but verification fails, the layout remains in
the report with a separate verification error and the CLI exits nonzero.

The sample safely reads a line and counts lowercase vowels. GDB stops at the
selected function's normal source breakpoint, before it reads input. No
buffer overflow or measurement printing is needed in the sample.

Build flags retain frame pointers and disable stack protection and PIE for a
controlled teaching baseline. At the selected stop, the analyzer reads the
local array's address and size. It detects the target architecture through GDB
and checks that it matches the requested build. The supported layouts are:

| Target | GCC flag | Frame setup | Saved return slot | Return-address size |
| --- | --- | --- | --- | --- |
| 32-bit i386 | `-m32` | `push ebp; mov ebp,esp` | EBP + 4 | 4 bytes |
| 64-bit x86-64 | `-m64` | `push rbp; mov rbp,rsp` | RBP + 8 | 8 bytes |

Before using either formula, it checks that the standard prologue precedes the
paused instruction, and rejects a prefix with branches, frame teardown, or
unsupported uses of the frame register (including its smaller register aliases).
This is a conservative straight-line check, not a general control-flow analyzer:
valid frames with unusual prologues or later breakpoints can be unsupported.
It assumes ordinary ABI-compliant calls and does not prove that arbitrary
machine code or memory corruption cannot change the frame. It also validates
the stored return address against GDB's unwound
caller PC, and checks that the array fits below the frame pointer in the local frame.

Offset = return-slot address - array start address.
Gap = offset - actual array size.

The gap can contain saved registers, other variables and padding. It is not
classified further. Diagrams show increasing addresses and are not to scale.
Measurements are snapshots at a particular execution point; they do not prove
that a program is vulnerable or predict another function's layout.

O0 disables most optimization; O1 and O2 allow increasingly aggressive code
transformations. Variables can disappear or lose inspectable locations.
Such cases are reported as unsupported rather than assigned a guessed offset.
With some optimized builds, GDB's default function breakpoint stops at function
entry before frame setup. This is also reported as unsupported. Start with `O0`,
or use `--break-at` to select a location after frame setup where the array is in scope.
Inlining, unusual frames, non-stack arrays, missing debug information, and
functions never reached may also prevent measurement. Identical offsets across
optimization settings are valid results. GDB must have embedded Python support
and permission to debug child processes. WSL2 is recommended.

The CLI exits 0 when every measurement succeeds, 1 for failed/unsupported
configurations, and 2 for setup or argument errors. Per-process timeouts prevent
unbounded waits. This prototype does not support arbitrary functions or ABIs:
ARM, the x32 ABI, and native Windows targets are outside its scope. Frame-pointer-free
functions remain unsupported even on x86-64. The normal x86-64 red zone is left
enabled; a leaf-function array there can be measured if the frame checks pass.

## Validation

Run `python3 -m unittest -v test_analyzer` inside WSL. Integration tests compile
freestanding 32-bit and 64-bit fixtures without libc, check live GDB measurements
at O0 and O2, reject unsupported frames and mismatched architectures, and verify
memory changes through the entire return slot. End-to-end CLI tests also build
the bounded-read example, exercise default/32/64/both selections and input-length
trials, and check JSON, CSV, and HTML output. These CLI tests require multilib libc.

## Earlier learning examples

overflow.c and C_LAB.md contain the separate, intentionally vulnerable native
C demonstration, which remains 32-bit-only. They are not used by the analyzer.
The previous Python-only
stack model is separate as well, if present.
