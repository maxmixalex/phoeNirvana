"""Replay selected power and USB messages through the stock CX callback.

Use with test_stock.py and the same private initialized CX OS 4.5.0 RAM.
"""

import argparse
import ctypes as ct
import subprocess
import tempfile
from pathlib import Path

from test_stock import REGS, STACK, Stock, array, pack
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC

STAMP = 0x11369F88
SOURCE = 0x1128EEDC
TIME = 123456
UNKNOWN = 0xFFFFFFFF


class Events(Stock):
    def hook(self, m, pc, size, ctx):
        answer = 0
        if pc == 0x10958548:
            self.events.append(m.reg_read(REGS[1]))
        elif pc == 0x1012C4BC:
            answer = TIME
        elif pc == 0x100E70B4:
            self.prepare = m.reg_read(REGS[0])
        elif pc == 0x100E73E0:
            self.init = True
        elif pc == 0x100E7054:
            assert self.init
        else:
            super().hook(m, pc, size, ctx)
            return
        m.reg_write(REGS[0], answer)
        m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))


def check(stock, lib):
    m = stock.vm
    cases = [(0x100001, b"", mv) for mv in (2999, 3000, 3001)]
    cases.extend((id_, b"", 0) for id_ in (0x100003, 0x10000A, 0x71000C))
    cases.extend((0x100005, pack(n), 0) for n in (0, 2, 8, 0x80000002, 0x80000008))
    for id_ in (0x710009, 0x71000A, 0x71000B, 0x71000D):
        for port in (0, 1):
            for mode in (0, 1, 2, 3, 4):
                cases.append((id_, pack(port, mode), 0))
    for id_, data, mv in cases:
        stock.events = []
        stock.aux = [mv]
        stock.init = False
        stock.prepare = 0
        m.mem_write(STACK - 256, data)
        m.mem_write(SOURCE, b"\xff")
        m.mem_write(STAMP, pack(UNKNOWN))
        stock.call(0x100E0CF0, 0, id_, STACK - 256 if data else 0)
        src = stock.word(SOURCE) & 255
        stamp = stock.word(STAMP)
        out = array(0, 0, 0, 0, 0, 0)
        assert lib.cx_charge_translate(id_, data, len(data), TIME, mv, out) == 0
        assert list(out) == [
            (stock.events or [0])[0],
            src if src != 255 else -1,
            stamp if stamp != UNKNOWN else 0,
            int(stamp != UNKNOWN),
            stock.prepare,
            int(stock.init),
        ], (id_, data.hex(), list(out))
    for id_, length in [(0x710009, 7), (0x71000A, 0), (0x100005, 3)]:
        out = array(3, 4, 5, 6, 7, 8)
        old = bytes(out)
        assert lib.cx_charge_translate(id_, bytes(8), length, TIME, 3000, out) < 0
        assert bytes(out) == old
    print(f"{len(cases)} stock publisher cases matched, truncated payloads ignored")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "events.so"
        src = Path(__file__).resolve().with_name("charge_events.c")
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
            check(Events(f.read(0x1400000)), ct.CDLL(str(obj)))
