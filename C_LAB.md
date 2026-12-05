# Real 32-bit C experiment

`overflow.c` contains a real, deliberately unchecked copy into a 16-byte stack
buffer. It prints the measured offset to the saved return-address slot.
The offset is not assumed to be the Python model's 20 bytes.

## Build in Linux / WSL (GCC)

On Ubuntu/Debian, install the prerequisites if needed:

```sh
sudo apt update
sudo apt install gcc-multilib gdb
```

Build and run from this project directory:

```sh
gcc -m32 -std=c11 -O0 -g -fno-stack-protector -fno-omit-frame-pointer -fno-pie -no-pie overflow.c -o overflow
./overflow
```

The flags retain the x86 frame pointer and deliberately disable stack
protection for this experiment. The source rejects 64-bit builds. No executable
stack is needed. The slot calculation assumes this GCC x86 frame layout.

## Input lengths

First run with a short string such as AAAA and read the printed decimal offset N.

- N ASCII A characters stop before the return-address slot.
- N + 1 characters reach its first byte.
- N + 4 characters cover all four bytes with 0x41414141.

For example, ONLY if the printed offset is 32, generate 36 bytes:

```sh
python3 -c 'print("A" * 36)' | ./overflow
```

Input ends at newline or EOF. No terminating null byte is added. The reader
caps input at 256 bytes, still far beyond the 16-byte buffer's capacity.
Overflow can corrupt the saved frame pointer too; a crash alone does not prove
the return-address slot was overwritten. Native overflow is undefined behavior
in C, and addresses may vary between runs.

## Verify in GDB

```sh
gdb ./overflow
```

Use `list vulnerable` to find the line containing `puts("Input copied...`.
Set `break overflow.c:LINE` with that line number, then `run`. Enter input.
At the breakpoint, inspect:

```text
print/x &buffer
print/x $ebp+4
x/4bx $ebp+4
```

This directly shows the four bytes of the saved return address before the
function returns. After a full overwrite with A bytes, continuing will typically
crash as it attempts to return to 0x41414141.

The original `stack_model.py` remains a separate Python simulation.
