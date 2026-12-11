#!/usr/bin/env python3
"""Compile and execute the SI-2 ARM block adapter; synthetic host files only."""
from pathlib import Path
import argparse
import hashlib
import io
import json
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--historical-root", type=Path, required=True)
    ap.add_argument("--directory", type=Path, required=True)
    args = ap.parse_args()
    history = args.historical_root.resolve(strict=True)
    output = args.directory.resolve()
    output.mkdir(parents=True, exist_ok=False)
    for name in ("pnvb_block.c", "pnvb_block.h"):
        shutil.copyfile(ROOT/"src/virtual_disk"/name, output/name)
    command = [sys.executable, str(history/"recovery/j3-j4-development/tools/run-native.py"),
               "--work", str(history/"recovery/j4-native-rebuild/work"), "--writable", str(output),
               "--", "arm-none-eabi-gcc", "-std=c11", "-mcpu=arm926ej-s", "-marm", "-Os",
               "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
               "-fno-asynchronous-unwind-tables", "-Wall", "-Wextra", "-Werror", "-nostdlib",
               "-Wl,-Ttext=0x12000000,--entry=pnvb_init", str(output/"pnvb_block.c"),
               "-o", str(output/"pnvb_block.elf")]
    build = subprocess.run(command, capture_output=True, text=True, timeout=60)
    (output/"build.log").write_text(build.stdout+build.stderr)
    if build.returncode:
        raise RuntimeError(build.stderr)
    sys.path[:0] = [str(history/"recovery/review-python-deps"), str(ROOT/"host")]
    from phoedisk import VirtualDisk
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                  UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                                  UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                                  UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR,
                                  UC_CPU_ARM_926)
    from elftools.elf.elffile import ELFFile

    elfbytes = (output/"pnvb_block.elf").read_bytes()
    elf = ELFFile(io.BytesIO(elfbytes))
    syms = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_926)
    u.ctl_set_tcg_buffer_size(4*1024*1024)
    for address, length in [(0x12000000, 0x10000), (0x20000000, 0x1000),
                            (0x21000000, 0x1000), (0x30000000, 0x10000)]:
        u.mem_map(address, length)
    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_LOAD" and segment["p_filesz"]:
            u.mem_write(segment["p_vaddr"], segment.data())
    regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
    saved = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
             UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11]
    context, buffer, low, high = 0x30000000, 0x30001000, 0x30001000, 0x3000e000
    stack, stop, callback, opaque = 0x3000ff00, 0x21000000, 0x20000000, 0x51d20001
    trace, cases, failure = [], [], {"op": None, "nth": 1, "seen": 0}
    disk = VirtualDisk(output/"synthetic.sqlite", create=True)

    def transport(uc, pc, size, _):
        token, op, lba, address = [uc.reg_read(r) for r in regs]
        n = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP), 4))[0]
        assert token == opaque
        trace.append({"op": op, "lba": lba, "count": n, "buffer": hex(address)})
        result = 0
        if failure["op"] == op:
            failure["seen"] += 1
            if failure["seen"] == failure["nth"]:
                result = 0xffffffff
        if not result:
            if op == 1:
                assert 1 <= n <= 4
                uc.mem_write(address, disk.read(lba, n))
            elif op == 2:
                assert 1 <= n <= 4
                disk.write(lba, bytes(uc.mem_read(address, n*2048)))
            elif op == 3:
                assert lba == n == address == 0
                disk.sync()
            elif op == 4:
                assert lba == n == address == 0
            else:
                raise AssertionError("unknown native transport operation")
        uc.reg_write(UC_ARM_REG_R0, result)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    u.hook_add(UC_HOOK_CODE, transport, begin=callback, end=callback)

    def call(name, *values):
        u.reg_write(UC_ARM_REG_CPSR, 0x10)
        u.reg_write(UC_ARM_REG_SP, stack)
        u.reg_write(UC_ARM_REG_LR, stop)
        for reg, value in zip(saved, range(0xabb00000, 0xabb00008)):
            u.reg_write(reg, value)
        for index, value in enumerate(values):
            if index < 4:
                u.reg_write(regs[index], value)
            else:
                u.mem_write(stack+4*(index-4), struct.pack("<I", value))
        u.emu_start(syms[name], stop, count=100000, timeout=2000000)
        assert u.reg_read(UC_ARM_REG_PC) == stop
        assert u.reg_read(UC_ARM_REG_SP) == stack
        assert [u.reg_read(r) for r in saved] == list(range(0xabb00000, 0xabb00008))
        return u.reg_read(UC_ARM_REG_R0)

    def fresh():
        failure.update(op=None, nth=1, seen=0)
        assert call("pnvb_init", context, callback, opaque, disk.sectors, low, high) == 0
        assert call("pnvb_bind", context) == 0

    def check(label, name, values, expected, transfers):
        before = len(trace)
        result = call(name, *values)
        record = {"case": label, "function": name, "return": result,
                  "expected": expected & 0xffffffff, "transport_calls": len(trace)-before,
                  "ABI_preserved": True,
                  "passed": result == expected & 0xffffffff and len(trace)-before == transfers}
        cases.append(record)
        assert record["passed"], record

    fresh()
    device_bytes = call("pnvb_device_bytes")
    assert device_bytes <= 64
    check("native open probes backend", "pnvb_fx_open", [0, 0, 0], 0, 1)
    payload = bytes((i*31+(i >> 8)*17) & 255 for i in range(5*2048))
    u.mem_write(buffer, payload)
    check("five-sector write splits 4+1", "pnvb_fx_io", [0, 10, buffer, 5, 0], 0, 2)
    u.mem_write(buffer, b"!"*len(payload))
    check("five-sector read splits 4+1", "pnvb_fx_io", [0, 10, buffer, 5, 1], 0, 2)
    assert bytes(u.mem_read(buffer, len(payload))) == payload
    check("geometry reports exact logical capacity", "pnvb_fx_ioctl", [0, 0, buffer], 0, 0)
    assert struct.unpack("<6I", u.mem_read(buffer, 24)) == (32768, 2048, 64, 4, 128, 2)
    for label, values in [
            ("wrong logical device", [1, 0, buffer, 1, 1]),
            ("zero transfer", [0, 0, buffer, 0, 1]),
            ("past end", [0, 32767, buffer, 2, 0]),
            ("LBA overflow", [0, 0xffffffff, buffer, 2, 0]),
            ("buffer below region", [0, 0, low-1, 1, 1]),
            ("buffer spans region", [0, 0, high-1, 1, 1]),
            ("invalid direction", [0, 0, buffer, 1, 2]),
            ("large count rejected before pointer arithmetic", [0, 0, buffer, 65535, 1])]:
        check(label, "pnvb_fx_io", values, -3003 if values[0] else -3002, 0)
    check("unknown ioctl", "pnvb_fx_ioctl", [0, 0x5555, buffer], -3002, 0)
    check("misaligned geometry rejected", "pnvb_fx_ioctl", [0, 0, buffer+1], -3002, 0)
    u.mem_write(buffer, struct.pack("<II", 10, 5))
    before = disk.state()
    check("advisory discard leaves logical bytes intact", "pnvb_fx_ioctl", [0, 0x5102, buffer], 0, 0)
    assert disk.state() == before
    check("explicit ioctl flush is backend barrier", "pnvb_fx_ioctl", [0, 0x5103, 0], 0, 1)
    check("close is backend barrier", "pnvb_fx_close", [0], 0, 1)
    for op, label, values in [(1, "read", [0, 0, buffer, 1, 1]),
                              (2, "write", [0, 0, buffer, 1, 0])]:
        fresh()
        failure.update(op=op)
        check(label+" failure propagated", "pnvb_fx_io", values, -3035, 1)
        check(label+" failure poisons session", "pnvb_fx_status", [0], -3003, 0)
    fresh()
    failure.update(op=3)
    check("flush failure propagated", "pnvb_fx_ioctl", [0, 0x5103, 0], -3035, 1)
    check("failed flush blocks further reads", "pnvb_fx_io", [0, 0, buffer, 1, 1], -3003, 0)
    fresh()
    failure.update(op=2, nth=2)
    u.mem_write(buffer, b"Q"*10240)
    check("second write chunk fails without retry", "pnvb_fx_io", [0, 100, buffer, 5, 0], -3035, 2)
    assert disk.read(100, 4) == b"Q"*8192 and disk.read(104) == bytes(2048)
    check("partial transfer poisons later writes", "pnvb_fx_io", [0, 104, buffer, 1, 0], -3003, 0)
    fresh()
    check("invalid reinit fails closed", "pnvb_init", [context, 0, opaque, 32768, low, high], -3002, 0)
    check("old binding unusable after failed reinit", "pnvb_fx_status", [0], -3003, 0)
    fresh()
    check("invalid bind clears prior binding", "pnvb_bind", [0], -3002, 0)
    check("cleared binding unusable", "pnvb_fx_status", [0], -3003, 0)
    # Execute the small ARM trampoline itself. A synthetic caller frame is
    # sufficient to check the exact status-store ABI; full REL integration is
    # separately verified by the root's native filesystem harness.
    frame, stub = 0x3000f800, 0x20000100
    u.mem_write(stub, struct.pack("<III", 0xe59f0000, 0xe12fff1e, (-3035) & 0xffffffff))
    u.mem_write(frame-12, bytes(4))
    u.reg_write(UC_ARM_REG_CPSR, 0x10)
    u.reg_write(UC_ARM_REG_SP, stack)
    u.reg_write(UC_ARM_REG_LR, stop)
    for reg, value in zip(saved, range(0xabb00000, 0xabb00008)):
        u.reg_write(reg, value)
    u.reg_write(UC_ARM_REG_R11, frame)
    u.reg_write(UC_ARM_REG_R3, stub)
    u.emu_start(syms["pnvb_rel_flush_bridge"], stop, count=10000)
    assert u.reg_read(UC_ARM_REG_PC) == stop and u.reg_read(UC_ARM_REG_SP) == stack
    assert [u.reg_read(r) for r in saved] == list(range(0xabb00000, 0xabb00007))+[frame]
    assert struct.unpack("<I", u.mem_read(frame-12, 4))[0] == (-3035) & 0xffffffff
    cases.append({"case": "ARM flush bridge stores callback failure in caller result slot",
                  "ABI_preserved": True, "passed": True})
    state = disk.state()
    identity = disk.image_uuid
    disk.close()
    with VirtualDisk(output/"synthetic.sqlite", expected_uuid=identity) as reopened:
        assert reopened.state() == state
        assert reopened.read(100, 4) == b"Q"*8192
    report = {"pass": all(case["passed"] for case in cases), "model_only": True,
              "native_component_bootable": False, "device_bytes": device_bytes,
              "max_transfer_bytes": 8192, "heap_allocation_bytes": 0,
              "cases": cases, "transport_calls": len(trace), "transport_trace": trace,
              "sources": {name: hashlib.sha256((output/name).read_bytes()).hexdigest()
                          for name in ("pnvb_block.c", "pnvb_block.h")},
              "host_source_sha256": hashlib.sha256((ROOT/"host/phoedisk/store.py").read_bytes()).hexdigest(),
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "elf_sha256": hashlib.sha256(elfbytes).hexdigest(), "build_command": command,
              "durable_host_state": state,
              "limitations": ["Single-device trusted callbacks; no hardware containment",
                              "Multi-chunk writes can persist a prefix before failure",
                              "UUID/version binding belongs to host transport session",
                              "No native flash, USB or physical flush validation"]}
    (output/"RESULT.json").write_text(json.dumps(report, indent=2)+"\n")
    # The generated logical state is disposable, not a release/resource image.
    (output/"synthetic.sqlite").unlink()
    print(json.dumps({"pass": report["pass"], "cases": len(cases),
                      "device_bytes": device_bytes, "elf_sha256": report["elf_sha256"]}))


if __name__ == "__main__":
    main()
