"""Compare the CX battery arithmetic with a private 4.5.0.1180 RAM image.

The original CPU code executes in Unicorn. Only ADC inputs, timer, logger,
event and lock calls are simulated. The model never invokes physical I/O.
"""

import argparse
import ctypes as ct
import itertools
import struct
import subprocess
import tempfile
from pathlib import Path

import unicorn as uc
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
STACK = 0x20001000
STOP = 0x20001FF0
FILTER = 0x11369D4C
SCALE = 0x1128ECE4
FLAGS = 0x11369CF0
POWER = ct.c_int32 * 59
ARRAY = ct.c_int32
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def array(*args):
    return (ARRAY * len(args))(*args)


def pack(*args):
    return struct.pack(f"<{len(args)}I", *args)


class Stock:
    def __init__(self, ram):
        self.vm = m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(UC_CPU_ARM_926)
        m.mem_map(BASE, len(ram))
        m.mem_write(BASE, ram)
        m.mem_map(STACK - 4096, 8192)
        assert self.word(BASE + 32) == 0x103B1860 and self.word(0x11363AB0) & 0x80
        m.hook_add(uc.UC_HOOK_CODE, self.hook)
        self.raw = [0] * 7
        self.samples = []
        self.aux = []
        self.events = []

    def word(self, address):
        return int.from_bytes(self.vm.mem_read(address, 4), "little")

    def hook(self, m, pc, size, ctx):
        if pc == 0x100DCD38:
            answer = self.samples.pop(0) if self.samples else self.raw[m.reg_read(REGS[0])]
        elif pc in (
            0x1021F964,
            0x1021F954,
            0x1007F5C0,
            0x100CC544,
            0x10337528,
            0x103373E0,
            0x100E19C0,
            0x100D2514,
        ):
            answer = 0
        elif pc == 0x103333C4:
            assert m.reg_read(REGS[0]) == 0x11369FE8
            self.events.append(m.reg_read(REGS[1]))
            answer = 0
        elif pc == 0x100E757C:
            answer = self.aux.pop(0)
        else:
            return
        m.reg_write(REGS[0], answer)
        m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))

    def call(self, pc, *args, end=STOP):
        m = self.vm
        m.reg_write(UC_ARM_REG_SP, STACK)
        m.reg_write(UC_ARM_REG_LR, end)
        for reg, value in zip(REGS, args, strict=False):
            m.reg_write(reg, value)
        m.emu_start(pc, end, count=20000)
        assert m.reg_read(UC_ARM_REG_PC) == end
        return ct.c_int32(m.reg_read(REGS[0])).value

    def calibration(self):
        p = POWER()
        p[0:9] = [self.word(SCALE + 4 + i * 4) for i in range(9)]
        p[9:23] = [self.word(0x11369B54 + i * 4) for i in range(14)]
        p[52] = self.word(0x11363AB0)
        return p

    def thresholds(self):
        t = []
        for i in range(5):
            start = self.word(FILTER + 24 * i + 20)
            t.extend(self.word(start + 4 * j) for j in range(14))
        return array(*t)


def check(stock, lib):
    m = stock.vm
    p = stock.calibration()
    val = ARRAY()
    for samples in (
        [1025, 1000, 1001, 1002, 0, 1000, 1050, 980, 1024, 1003],
        [1025] * 10,
        [0] * 10,
    ):
        stock.samples = list(samples)
        assert lib.cx_adc_reduce(array(*samples), ct.byref(val)) == 0
        assert stock.call(0x100DCFBC, 0) == val.value and not stock.samples
    samples = [1025] * 9 + [-1]
    assert lib.cx_adc_reduce(array(*samples), ct.byref(val)) < 0
    print("Trimmed ADC samples matched")
    count = 0
    for ratio, raw, ch in itertools.product(
        [(73, 73), (72, 76), (76, 72)], (72, 198, 550, 877, 933, 1025), range(7)
    ):
        p[0:2] = ratio
        m.mem_write(SCALE + 4, pack(*ratio))
        p[9 + 2 * ch] = 2986
        p[10 + 2 * ch] = 4009
        m.mem_write(0x11369B54 + 8 * ch, pack(2986, 4009))
        stock.raw[ch] = raw
        assert lib.cx_adc_voltage(p, ch, raw, ct.byref(val)) == 0
        expected = stock.call(0x100DD1C4, ch)
        assert val.value == expected, (ch, raw, ratio, val.value, expected)
        count += 1
    print(f"{count} ADC conversions matched")
    for sys, ref in [(300, 69), (526, 69), (527, 76), (528, 72), (870, 70)]:
        stock.raw[2] = sys
        stock.raw[3] = ref
        stock.call(0x100DD938)
        assert lib.cx_reference(p, sys, ref, sys, ct.byref(val)) == 0
        assert val.value == stock.word(SCALE + 8)
    print("ADC3 reference selection matched")
    m.mem_write(SCALE + 8, pack(p[1]))
    for mode in range(8):
        p[53] = mode
        p[48] = 3998
        m.mem_write(0x11369EFC, bytes([mode]))
        m.mem_write(0x11369D20, pack(3998))
        for adc1 in (400, 810):
            stock.raw[:5] = [878, adc1, 512, 74, 910]
            raw = array(878, adc1, 512, 910)
            v = array(0, 0, 0, 0)
            assert lib.cx_sample_mv(p, raw, v) == 0
            addr = STACK - 2048
            assert stock.call(0x100DFEB0, addr, addr + 4, addr + 8, addr + 12) == 0
            assert list(v) == [stock.word(addr + 4 * i) for i in range(4)], (
                mode,
                list(v),
                [stock.word(addr + 4 * i) for i in range(4)],
            )
    print("16 pack and source measurements matched")
    levels = stock.thresholds()
    cases = 0
    for sys, initial, level, counter, aux in itertools.product(
        (2900, 2950, 3050, 3100, 3250, 3275, 3399, 3400, 3700),
        (0, 8),
        (0, 4, 6),
        (0, 58, 59),
        ((2999, 3001), (3000, 3000), (3001, 2999)),
    ):
        for i in range(5):
            values = [sys, sys, sys, initial, level]
            m.mem_write(FILTER + 24 * i, pack(*values))
            p[23 + 5 * i : 28 + 5 * i] = values
        p[49:51] = [counter, 2]
        m.mem_write(FLAGS, pack(counter, 2))
        one = (1450, 1470, sys, 3599)
        two = (1451, 1500, sys, 3750)
        stock.aux = list(aux)
        stock.events = []
        e = array(0, 0)
        m.mem_write(STACK + 0x20, pack(*one[::-1]))
        m.mem_write(STACK + 0x10, pack(*two[::-1]))
        stock.call(0x100E0274, end=0x100E036C)
        assert lib.cx_update(p, levels, array(*one), array(*two), array(*aux), e) == 0
        assert (stock.events or [0]) == [e[0]]
        assert e[1] == int(e[0] == 2)
        assert p[49:51] == [stock.word(FLAGS), stock.word(FLAGS + 4) & 255]
        for k in range(5):
            assert p[23 + 5 * k : 28 + 5 * k] == [
                stock.word(FILTER + 24 * k + 4 * j) for j in range(5)
            ]
        cases += 1
    print(f"{cases} filtered pairs and low-power decisions matched")
    before = bytes(p)
    assert lib.cx_update(p, levels, array(*one), array(1500, *two[1:]), None, e) == -2
    assert before == bytes(p)
    p[52] = 5
    assert lib.cx_update(p, levels, array(*one), array(*two), None, e) == -3
    print("Unstable pair retained state and early-board profile declined")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "monitor.so"
        src = Path(__file__).resolve().with_name("monitor.c")
        subprocess.run(
            [
                "cc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fPIC",
                "-shared",
                "-O2",
                str(src),
                "-o",
                str(obj),
            ],
            check=True,
        )
        with args.ram.open("rb") as f:
            check(Stock(f.read(0x1400000)), ct.CDLL(str(obj)))
