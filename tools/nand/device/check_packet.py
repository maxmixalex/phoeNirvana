#!/usr/bin/env python3
"""Compare the stock CX OS 4.5.0 NavNet frame builder with the browser encoder.

This runs the private, already loaded ARM code. The only substitute services
are logging and allocation. Sequence numbers are assigned later by the USB
transport, so both encoders use the same pre-send value here.
"""

import argparse
import json
import subprocess
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

BASE = 0x10000000
SCRATCH = 0x20000000
BUILDER = 0x100A4ADC
ALLOC = 0x100A4A20
LOG = 0x100A3984
RESULT = SCRATCH + 1024
STOP = SCRATCH + 2048


def service(cpu, pc, size, ctx):
    if pc == ALLOC:
        assert 16 <= cpu.reg_read(UC_ARM_REG_R0) <= 270
        cpu.reg_write(UC_ARM_REG_R0, RESULT)
    cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("os", type=Path)
    cli.add_argument("wire", type=Path)
    cli.add_argument("protocol", type=Path)
    options = cli.parse_args()
    app = json.loads(options.wire.read_text())["to_pc"]
    source = options.os.read_bytes()
    assert int.from_bytes(source[32:36], "little") == 0x103B1860
    m = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    m.ctl_set_cpu_model(UC_CPU_ARM_926)
    m.mem_map(BASE, 0x4000000)
    m.mem_write(BASE, source)
    m.mem_map(SCRATCH, 0x20000)
    for addr in (ALLOC, LOG):
        m.hook_add(UC_HOOK_CODE, service, begin=addr, end=addr)
    frames = []
    for packet in app:
        data = bytes.fromhex(packet)
        m.mem_write(SCRATCH, data)
        m.reg_write(UC_ARM_REG_SP, SCRATCH + 0x1F000)
        m.reg_write(UC_ARM_REG_LR, STOP)
        m.reg_write(UC_ARM_REG_R0, 0x80506401)
        m.reg_write(UC_ARM_REG_R1, 0x5D316400)
        m.reg_write(UC_ARM_REG_R2, SCRATCH)
        m.reg_write(UC_ARM_REG_R3, len(data))
        m.emu_start(BUILDER, STOP, count=100000)
        assert m.reg_read(UC_ARM_REG_PC) == STOP and m.reg_read(UC_ARM_REG_R0) == RESULT
        frames.append(m.mem_read(RESULT, len(data) + 16).hex())
    code = """
const P=require(process.argv[1]);
const app=JSON.parse(require('fs').readFileSync(0,'utf8'));
const frames=app.map(h=>Buffer.from(P.encode(P.CALC,0x8050,P.HOST,P.SERVICE,0,0,Buffer.from(h,'hex'))).toString('hex'));
console.log(JSON.stringify(frames))
"""
    expected = json.loads(
        subprocess.check_output(
            ["node", "-e", code, str(options.protocol.resolve())],
            input=json.dumps(app).encode(),
        )
    )
    assert frames == expected
    print(f"{len(frames)} native NavNet frames match WebUSB byte-for-byte (pre-send).")


if __name__ == "__main__":
    main()
