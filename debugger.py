"""Measure a live GCC i386 or x86-64 frame using GDB's embedded Python."""
import json
from pathlib import Path
import subprocess
import shlex


def measure(executable, function, buffer_name, breakpoint, workdir, gdb="gdb", input_file=None, after=None, bits=None):
    # Quote the stdin path for the shell GDB uses to launch the inferior.
    stdin_path = str(Path(input_file).resolve()) if input_file is not None else "/dev/null"
    run_command = "run < " + shlex.quote(stdin_path)
    script = '''import gdb, json, re

def verify_frame_setup(frame, frame_register, stack_register):
    # Deliberately accept only a standard, straight-line x86 frame setup.
    # The breakpoint instruction has not executed, so exclude it from the scan.
    gdb.execute("set disassembly-flavor intel")
    block = frame.block()
    while block is not None and block.function is None:
        block = block.superblock
    if block is None:
        raise ValueError("Cannot find the function's assembly boundaries")
    pc = int(frame.pc())
    instructions = [item for item in frame.architecture().disassemble(int(block.start), pc)
                    if item["addr"] < pc]
    decoded = []
    for item in instructions:
        text = item["asm"].split("#", 1)[0].strip().lower()
        parts = text.split(None, 1)
        decoded.append((parts[0], re.sub(r"\\s+", "", parts[1]) if len(parts) > 1 else ""))
    while decoded and decoded[0][0] in ("endbr32", "endbr64", "nop", "nopl", "nopw"):
        decoded.pop(0)
    setup = [("push", frame_register), ("mov", frame_register + "," + stack_register)]
    if decoded[:2] != setup:
        raise ValueError("Cannot verify standard push " + frame_register + "; mov "
                         + frame_register + "," + stack_register + " setup before this breakpoint")
    frame_aliases = ("rbp", "ebp", "bp", "bpl")
    for mnemonic, operands in decoded[2:]:
        # Without tracing control flow, do not claim verification past branches.
        if mnemonic.startswith(("j", "loop", "ret")) or mnemonic in (
                "leave", "enter", "popa", "popad", "popal", "iret", "iretd", "iretq"):
            raise ValueError("Cannot verify " + frame_register.upper()
                             + " across control flow or frame teardown; choose an earlier breakpoint")
        # Remove memory operands, which use the frame register without writing it.
        registers = re.sub(r"\\[[^]]*\\]", "memory", operands).split(",")
        if any(reg in frame_aliases for reg in registers):
            # These forms only read the frame register. Reject unknown uses.
            read_only = (mnemonic in ("push", "cmp", "test") or
                         (mnemonic in ("mov", "lea") and registers[0] not in frame_aliases))
            if not read_only:
                raise ValueError("Instruction may modify " + frame_register.upper()
                                 + " before this breakpoint: " + mnemonic + " " + operands)
    return "standard prologue and straight-line prefix checked; caller return validated"

def verify_input(before_breakpoint, address, size, slot, frame_pointer, frame_register, return_bytes):
    # Keep the original addresses: an overflow can corrupt frame unwinding.
    length = slot + return_bytes - address
    if length > 65536:
        raise ValueError("Verification snapshot exceeds the 64 KiB limit")
    inferior = gdb.selected_inferior()
    before = bytes(inferior.read_memory(address, length))
    before_breakpoint.enabled = False
    after_breakpoint = gdb.Breakpoint(AFTER, internal=True, temporary=True)
    after_breakpoint.condition = "$" + frame_register + " == " + str(frame_pointer)
    stops = []
    def record_stop(event):
        stops.append(event)
    gdb.events.stop.connect(record_stop)
    try:
        gdb.execute("continue")
    finally:
        gdb.events.stop.disconnect(record_stop)
    if not stops or not isinstance(stops[-1], gdb.BreakpointEvent) or after_breakpoint not in stops[-1].breakpoints:
        raise ValueError("Program exited or stopped before the requested after-copy breakpoint")
    current = gdb.selected_frame()
    if current.name() != FUNCTION or int(current.read_register(frame_register)) != frame_pointer:
        raise ValueError("After-copy breakpoint must be in the original function frame")
    after = bytes(inferior.read_memory(address, length))
    changed = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
    return_index = slot - address
    output = dict(status="ok", snapshot_bytes=length,
                  buffer_before_hex=before[:size].hex(" "), buffer_after_hex=after[:size].hex(" "),
                  region_before_hex=before.hex(" "), region_after_hex=after.hex(" "),
                  changed_offsets=changed,
                  changed_outside_array=[i for i in changed if i >= size],
                  return_before_hex=before[return_index:].hex(" "),
                  return_after_hex=after[return_index:].hex(" "),
                  return_changed=before[return_index:] != after[return_index:],
                  changed_to_zero_offsets=[i for i in changed if after[i] == 0],
                  zero_offsets_in_array=[i for i, byte in enumerate(after[:size]) if byte == 0],
                  note="Snapshots show changes, not all writes or their cause. Unchanged bytes may have been written. Zero bytes do not prove a terminator, and differences do not identify a decoder.")
    if INPUT_FILE is not None:
        with open(INPUT_FILE, "rb") as stream:
            raw = stream.read(size)
        output["input_file_prefix_hex"] = raw.hex(" ")
        output["input_prefix_matches_array"] = bool(raw) and after[:len(raw)] == raw
    return output

try:
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set breakpoint pending off")
    before_breakpoint = gdb.Breakpoint(BREAKPOINT)
    gdb.execute(RUN_COMMAND)
    frame = gdb.selected_frame()
    if frame.name() != FUNCTION:
        raise ValueError("Selected breakpoint did not stop in the requested function")
    pointer_bytes = int(gdb.parse_and_eval("sizeof(void*)"))
    target_arch = frame.architecture().name()
    if target_arch == "i386" and pointer_bytes == 4:
        architecture, frame_register, stack_register = "i386", "ebp", "esp"
    elif target_arch == "i386:x86-64" and pointer_bytes == 8:
        architecture, frame_register, stack_register = "x86_64", "rbp", "rsp"
    else:
        raise ValueError("Only i386 (32-bit) and x86-64 (64-bit) targets are supported; got " + target_arch)
    if EXPECTED_BITS is not None and pointer_bytes * 8 != EXPECTED_BITS:
        raise ValueError("Target architecture does not match the requested " + str(EXPECTED_BITS) + "-bit build")
    frame_check = verify_frame_setup(frame, frame_register, stack_register)
    value = frame.read_var(BUFFER)
    typ = value.type.strip_typedefs()
    if typ.code != gdb.TYPE_CODE_ARRAY:
        raise ValueError("Selected variable must be an array, not a pointer")
    if value.is_optimized_out or value.address is None:
        raise ValueError("Array is optimized out or has no address")
    address = int(value.address)
    size = int(typ.sizeof)
    frame_pointer = int(frame.read_register(frame_register))
    slot = frame_pointer + pointer_bytes
    caller = frame.older()
    saved = int.from_bytes(bytes(gdb.selected_inferior().read_memory(slot, pointer_bytes)), "little")
    if caller is None or saved != int(caller.pc()):
        raise ValueError("Cannot validate " + frame_register.upper() + "+" + str(pointer_bytes)
                         + " against the unwound caller PC; choose a point after the prologue")
    offset = slot - address
    if address + size > frame_pointer or offset > 16 * 1024 * 1024:
        raise ValueError("Array is not within the supported local stack-frame layout")
    result = dict(status="ok", architecture=architecture, bits=pointer_bytes * 8,
                  return_address_bytes=pointer_bytes, frame_register=frame_register,
                  buffer_address=address, buffer_bytes=size,
                  return_slot=slot, offset=offset, gap_bytes=offset-size,
                  frame_pointer=frame_pointer, saved_return=saved, frame_check=frame_check, pc=int(frame.pc()),
                  source_line=frame.find_sal().line)
    if AFTER is not None:
        try:
            result["verification"] = verify_input(before_breakpoint, address, size, slot,
                                                  frame_pointer, frame_register, pointer_bytes)
        except Exception as exc:
            result["verification"] = dict(status="unsupported", error=str(exc))
except Exception as exc:
    result = dict(status="unsupported", error=str(exc))
print("STACKSEEKER_JSON=" + json.dumps(result))
'''
    script = ("FUNCTION = " + repr(function) + "\nBUFFER = " + repr(buffer_name)
              + "\nBREAKPOINT = " + repr(breakpoint or function)
              + "\nAFTER = " + repr(after)
              + "\nEXPECTED_BITS = " + repr(bits)
              + "\nINPUT_FILE = " + repr(stdin_path if input_file is not None else None)
              + "\nRUN_COMMAND = " + repr(run_command) + "\n" + script)
    script_path = Path(workdir) / "measure.py"
    script_path.write_text(script, encoding="utf-8")
    commands = Path(workdir) / "measure.gdb"
    commands.write_text("python\nexec(" + repr(script) + ")\nend\n", encoding="utf-8")
    result = subprocess.run([gdb, "-nx", "--batch", "-x", str(commands), str(executable)],
                            capture_output=True, text=True, timeout=30)
    log = result.stdout + result.stderr
    for line in result.stdout.splitlines():
        if line.startswith("STACKSEEKER_JSON="):
            return json.loads(line.split("=", 1)[1]), log
    return {"status": "debugger_error", "error": "GDB returned no measurement; see log"}, log
