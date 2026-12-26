# SPDX-License-Identifier: MIT
"""Execute the linked physical reader through the actual OS driver.
Only the peripheral bus and active task's stack bounds are simulated.
"""

import argparse
import gzip
from pathlib import Path
from struct import pack

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

CODE = 0x20000000
OUT = CODE + 0x10000
SCRATCH = OUT + 4096
SP = CODE + 0x20000
STOP = CODE + 0x8000


class Model:
    def __init__(self, app, os, flash, family):
        self.cpu = m = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        m.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.flash = flash
        self.family = family
        data = os.read_bytes()
        m.mem_map(0x10000000, 0x4000000)
        m.mem_write(0x10000000, data)
        m.mem_map(CODE, 0x20000)
        with app.open("rb") as file:
            elf = ELFFile(file)
            for s in elf.iter_segments():
                if s["p_type"] == "PT_LOAD":
                    m.mem_write(CODE + s["p_vaddr"], s.data())
            self.symbols = {
                s.name: CODE + s["st_value"]
                for s in elf.get_section_by_name(".symtab").iter_symbols()
            }
        if family == "cm":
            # The reduced CM stock .bin ends before the runtime .bss fields.
            self.ptr = 0x10B02C54
            self.dev = 0x10A94F5C
            if len(data) <= self.ptr - 0x10000000:
                m.mem_write(self.ptr, pack("<I", self.dev))
        else:
            self.ptr = 0x1135B134
            self.dev = 0x1128E678
        # The simulated application stack is independent of any suspended
        # foreground task. Present its interval to the real Nucleus stack check.
        current = 0x1140760C if family == "cx" else 0x10B89B34
        task = int.from_bytes(m.mem_read(current, 4), "little")
        if task and 0x10000000 <= task < 0x13FFF000:
            m.mem_write(task + 0x24, pack("<II", SP - 0x6000, SP))
        # Hardware read bus, OS RAM scratch, ready/clock registers.
        for a, n in [
            (0x81000000, 0x1000000),
            (0x8FFF1000, 4096),
            (0x900D0000, 4096),
            (0x900A0000, 4096),
            (0xA4000000, 0x20000),
        ]:
            m.mem_map(a, n)
        if family == "cx":
            if os.with_name("sram").is_file():
                sram = os.with_name("sram").read_bytes()
            else:
                with gzip.open(os.with_name("end.snp"), "rb") as stream:
                    snapshot = stream.read()
                sample = 0 if any(data[:256]) else 0x118C0000 - 0x10000000
                start = snapshot.find(data[sample : sample + 512]) - sample
                assert start >= 0x80004 and snapshot[start : start + len(data)] == data
                sram = snapshot[start + len(data) : start + len(data) + 0x20000]
            assert len(sram) == 0x20000
            m.mem_write(0xA4000000, sram)
        m.mem_write(0x8FFF1000, pack("<I", 32))
        m.mem_write(0x900A0000, pack("<I", 0x10000101))
        m.hook_add(UC_HOOK_MEM_WRITE, self.command, begin=0x81000000, end=0x81FFFFFF)
        m.hook_add(UC_HOOK_MEM_READ, self.data, begin=0x81000000, end=0x81FFFFFF)
        self.reset()

    def reset(self, fault=False, tails=()):
        self.count = 0
        self.pages = []
        self.tails = tails
        self.commands = []
        self.payload = b""
        self.fault = fault
        self.phase = "idle"

    def command(self, m, access, addr, size, value, ctx):
        assert size == 4
        self.commands.append((addr, value))
        if addr == 0x81918000 and value & 0xFFFF == 0:
            if self.pages:
                assert self.count == 2112
            self.count = 0
            page = value >> 16
            self.pages.append(page)
            self.flash.seek(page * 2112)
            self.payload = self.flash.read(2112)
            assert len(self.payload) == 2112
            if self.tails:
                # Model a marked block, with differences confined to the last spare byte.
                last = self.tails[len(self.pages) - 1]
                self.payload = self.payload[:2048] + b"\0" + self.payload[2049:-1] + bytes([last])
            self.phase = "read"
        elif addr == 0x81000000 and not value and self.payload and self.phase == "status":
            # Resume the data phase after a READ STATUS poll.
            self.phase = "read"
        elif addr == 0x81000380 and value == 0:
            self.phase = "status"
        else:
            raise AssertionError(("unexpected NAND command", hex(addr), hex(value)))

    def data(self, m, access, addr, size, value, ctx):
        assert size == 4 and addr == 0x81280000
        if self.phase == "read":
            v = self.payload[self.count : self.count + 4]
            assert len(v) == 4
            self.count += 4
        else:
            v = pack("<I", 0x40 | self.fault)
        m.mem_write(addr, v)

    def call(self, name, page=1, buf=OUT, scratch=SCRATCH):
        m = self.cpu
        m.reg_write(UC_ARM_REG_CPSR, 0xD3)
        m.reg_write(UC_ARM_REG_SP, SP)
        m.reg_write(UC_ARM_REG_LR, STOP)
        m.reg_write(UC_ARM_REG_R0, page)
        m.reg_write(UC_ARM_REG_R1, buf)
        m.reg_write(UC_ARM_REG_R2, scratch)
        m.mem_write(OUT - 4, b"X" * 2120)
        m.mem_write(SCRATCH - 4, b"Y" * 2120)
        try:
            m.emu_start(self.symbols[self.family + "_raw_" + name], STOP, count=750000)
            assert m.reg_read(UC_ARM_REG_PC) == STOP
        except Exception:
            print(
                f"PC {m.reg_read(UC_ARM_REG_PC):08x} LR {m.reg_read(UC_ARM_REG_LR):08x} SP {m.reg_read(UC_ARM_REG_SP):08x}"
            )
            raise
        assert m.reg_read(UC_ARM_REG_SP) == SP
        assert m.mem_read(OUT - 4, 4) == m.mem_read(OUT + 2112, 4) == b"XXXX"
        assert m.mem_read(SCRATCH - 4, 4) == m.mem_read(SCRATCH + 2112, 4) == b"YYYY"
        return m.reg_read(UC_ARM_REG_R0)

    def test(self):
        assert self.call("check") == 0
        for p in [0, 1, 63, 64, 2048, 32000, 65535]:
            self.reset()
            assert self.call("read", p) == 0
            assert self.commands[0] == (0x81918000, p << 16)
            assert self.commands[1:] in (
                [(0x81000380, 0)],
                [(0x81000380, 0), (0x81000000, 0), (0x81000380, 0)],
            )
            assert self.count == 2112 and self.cpu.mem_read(OUT, 2112) == self.payload
            print(self.family, p, "OK data+64 OOB")
        self.reset(True)
        assert self.call("read") == 0xFFFFFFFB
        assert self.count == 2112 and self.cpu.mem_read(OUT, 2112) == self.payload
        # 42816 is page zero of physical block 669. The marker is data,
        # not a reason to skip the page. A status warning alone triggers the retry.
        for expected, tails in ((0, (17,)), (1, (17, 17)), (2, (17, 18, 19))):
            self.reset(fault=bool(expected), tails=tails)
            assert self.call("capture", 42816) == expected
            assert self.pages == [42816] * len(tails)
            assert self.count == 2112 and self.cpu.mem_read(OUT, 2112) == self.payload
            assert self.payload[2048] == 0 and self.payload[-1] == tails[-1]
        print(self.family, "marked block, matching warning and unstable spare bytes OK")
        self.reset()
        for scratch in (0, OUT, OUT - 4, OUT + 4, SCRATCH + 1):
            assert self.call("capture", scratch=scratch) == 0xFFFFFFFD
        assert self.call("read", 65536) == 0xFFFFFFFD
        assert self.call("read", 0, OUT + 1) == 0xFFFFFFFD
        if self.ptr:
            self.cpu.mem_write(self.ptr, bytes(4))
            assert self.call("check") and self.call("read")
        self.cpu.mem_write(0x10000020, bytes([self.cpu.mem_read(0x10000020, 1)[0] ^ 1]))
        assert self.call("check") and self.call("read")
        assert not self.commands
        print(self.family, "read fault, out-of-range, alignment and device state OK")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("os", type=Path)
    cli.add_argument("family", choices=["cm", "cx"])
    cli.add_argument("image", type=Path)
    cli.add_argument("elf", type=Path)
    args = cli.parse_args()
    with args.image.open("rb") as f:
        Model(args.elf, args.os, f, args.family).test()
