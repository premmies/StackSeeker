"""Build reproducible GCC x86 configurations without a shell."""
import subprocess


def version(cc):
    return subprocess.run([cc, "--version"], capture_output=True, text=True,
                          check=True, timeout=15).stdout.splitlines()[0]


def build(source, output, size, optimization, cc="gcc", bits=32):
    if bits not in (32, 64):
        raise ValueError("Target must be 32-bit or 64-bit x86")
    command = [cc, f"-m{bits}", "-std=c11", "-g", f"-{optimization}",
               "-fno-omit-frame-pointer", "-fno-stack-protector",
               "-fno-pie", "-no-pie", f"-DBUFFER_SIZE={size}",
               str(source), "-o", str(output)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    return command, result.returncode, result.stdout + result.stderr
