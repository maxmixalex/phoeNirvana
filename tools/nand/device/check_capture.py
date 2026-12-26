#!/usr/bin/env python3
"""Drive the linked application using a simulated host and the original ARM NAND driver."""

import argparse
import binascii
import json
import struct
import sys
from pathlib import Path

from unicorn import UC_HOOK_CODE, UC_HOOK_INTR
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "page"))
from check_raw import CODE, OUT, SP, STOP, Model

REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
LEGACY = {
    0x1006F24C: 269,
    0x1006F5D0: 270,
    0x1006F8FC: 271,
    0x1006F938: 272,
    0x10070DB4: 273,
    0x10072CA8: 276,
    0x10073AE4: 277,
    0x10074040: 278,
    0x10079434: 283,
    0x10079500: 284,
}


def word(n):
    return n.to_bytes(4, "little")


def number(m, address):
    return int.from_bytes(m.mem_read(address, 4), "little")


class Link:
    def __init__(self, app, os, flash, family):
        self.model = Model(app, os, flash, family)
        self.cpu = m = self.model.cpu
        self.flash = flash
        self.family = family
        self.loader = 4 if family == "cm" else 36
        packed = app.with_suffix(".tns").read_bytes()
        assert packed[:4] == (b"PRG\0" if family == "cm" else b"Zehn")
        if family == "cx":
            assert packed[4:36] == struct.pack("<8I", 1, len(packed), 0, 1, 0, len(packed), 0, 268)
        assert self.model.symbols["main"] == CODE
        assert m.mem_read(CODE, len(packed) - self.loader) == packed[self.loader :]
        self.word = number(m, 0x10000020)
        flash.seek(0)
        prefix = flash.read(4224)
        self.fingerprint = binascii.crc32(prefix[:2048] + prefix[2112:4160])
        self.keys = (set(LEGACY.values()) - {271}) | {5, 6, 14, 30}
        m.hook_add(UC_HOOK_INTR, self.svc)
        if family == "cm":
            for addr in LEGACY:
                m.hook_add(UC_HOOK_CODE, self.cm_call, begin=addr, end=addr)

    def received(self, packet):
        self.to_pc.append(packet.hex())
        p = packet[:4]
        if p == b"PN30":
            assert packet == struct.pack(
                "<4s7I", p, 2, 1, 65536, 2112, self.maxpkt, self.word, self.fingerprint
            )
            if self.scenario == "status":
                self.model.fault = True
            assert not self.hello
            self.hello = True
            read = b"STOP" if self.scenario == "stop-early" else b"READ"
            self.reply = struct.pack("<4s3I", read, self.start, self.count, self.mode)
        elif p == b"DATA":
            assert self.hello and not self.reply and len(packet) <= self.maxpkt
            page, offset, n = struct.unpack_from("<IHH", packet, 4)
            assert page == self.expected and offset == len(self.raw) and len(packet) == 12 + n
            self.raw.extend(packet[12:])
        elif p in (b"ENDP", b"END1"):
            assert (p == b"END1") == (self.scenario == "status" and self.expected == self.start)
            if self.scenario == "status":
                self.model.fault = False
            page, crc = struct.unpack_from("<II", packet, 4)
            assert (page, len(self.raw)) == (self.expected, 2112)
            assert crc == binascii.crc32(self.raw)
            self.flash.seek(page * 2112)
            assert self.raw == self.flash.read(2112)
            self.expected += 1
            self.raw.clear()
            command = b"STOP" if self.scenario == "stop" else b"ACK!"
            self.reply = command + word(page) + word(crc ^ int(self.scenario == "bad-ack"))
        elif p == b"DONE":
            assert packet == b"DONE" + word(self.start) + word(self.count)
            assert self.expected == self.start + self.count and not self.reply
            self.done = True
        elif p == b"FAIL":
            self.failed = struct.unpack_from("<Ii", packet, 4)
        else:
            raise AssertionError(p)

    def call(self, m, svc):
        a, b, c, d = (m.reg_read(i) for i in REGS)
        r = 0
        if svc == 5:
            assert a == 2 * 2112 + 31 and not self.allocated
            r = OUT + 4
            self.allocated = True
        elif svc == 6:
            assert self.allocated and a == OUT + 4 and self.mask == 0xC0
            self.allocated = False
        elif svc == 14:
            r, self.mask = self.mask, a
        elif svc == 30:
            assert self.mask == 0 and a == 0
            assert m.mem_read(b, 22) == "NAND backup".encode("utf-16le")
            assert m.mem_read(number(m, d), 4) == b"DLG\0"
            self.dialog = True
        elif svc == 0x200002:
            r = 1
        elif svc == 0x200009:
            r = 0
        elif svc == 0x20000C:
            assert a in self.keys
            r = int(not (a == 272 and self.scenario == "no-svc"))
        elif svc == 284:
            assert not self.operation
            r = 100
            self.operation = True
        elif svc == 283:
            assert self.operation and a == 100
            self.operation = False
        elif svc == 278:
            assert self.operation and a == 100
        elif svc == 270:
            assert a == 100
            m.mem_write(b, word(101 if self.scenario != "no-node" else 0))
        elif svc == 269:
            assert a == 100
        elif svc == 276:
            assert a == 101 and b == 0x5D31
            m.mem_write(c, word(102))
            self.connected = True
        elif svc == 277:
            assert a == 102 and self.connected
            self.connected = False
        elif svc == 271:
            assert self.family == "cm"
            r = self.maxpkt
        elif svc == 273:
            assert a == 102 and self.connected
            if self.scenario == "write-error" and self.hello:
                r = 0xFFFFFFFF
            else:
                self.received(bytes(m.mem_read(b, c)))
        elif svc == 272:
            assert a == 102 and b == 20000 and self.connected and self.reply
            if self.scenario == "timeout":
                r = 0xFFFFFFFF
            else:
                assert len(self.reply) == d
                self.to_calc.append(self.reply.hex())
                m.mem_write(c, self.reply)
                m.mem_write(number(m, m.reg_read(UC_ARM_REG_SP)), word(d))
                self.reply = b""
        else:
            raise AssertionError(hex(svc))
        m.reg_write(UC_ARM_REG_R0, r)

    def svc(self, m, interrupt, _):
        assert interrupt == 2
        self.call(m, number(m, m.reg_read(UC_ARM_REG_PC) - 4) & 0xFFFFFF)

    def cm_call(self, m, pc, size, _):
        self.call(m, LEGACY[pc])
        m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))

    def run(self, start, count, scenario="ok"):
        self.scenario, self.start, self.count = scenario, start, count
        self.mode = 0 if scenario == "bad-mode" else 1
        self.maxpkt = 64 if scenario == "small" else 254
        self.model.reset(scenario == "read-fault")
        self.to_pc, self.to_calc = [], []
        self.dialog = False
        self.mask, self.expected = 0xC0, start
        self.allocated = self.connected = self.hello = self.done = self.operation = False
        self.failed = None
        self.reply = b""
        self.raw = bytearray()
        m = self.cpu
        m.mem_write(OUT, b"X" * 4288)
        m.reg_write(UC_ARM_REG_CPSR, 0xD3)
        m.reg_write(UC_ARM_REG_SP, SP)
        m.reg_write(UC_ARM_REG_LR, STOP)
        m.reg_write(UC_ARM_REG_R0, 1)
        m.reg_write(UC_ARM_REG_R1, 0)
        m.emu_start(CODE, STOP, count=3500000)
        assert m.reg_read(UC_ARM_REG_PC) == STOP and m.reg_read(UC_ARM_REG_SP) == SP
        assert not (self.allocated or self.connected or self.operation)
        assert m.mem_read(OUT, 4) == b"XXXX" == m.mem_read(OUT + 4260, 4)
        assert self.mask == 0xC0
        result = m.reg_read(UC_ARM_REG_R0)
        assert self.done == (scenario in ("ok", "small", "status"))
        assert (result == 0) == (self.done or scenario in ("stop", "stop-early")), result
        assert bool(self.failed) == (scenario in ("invalid", "bad-mode", "read-fault"))
        if self.done:
            pages = [v >> 16 for addr, v in self.model.commands if addr == 0x81918000]
            expected = [0, 1] + [n for n in range(start, start + count) if n >= 2]
            if scenario == "status":
                assert len(pages) - len(expected) in (1, 2)
                expected[2:2] = [start] * (len(pages) - len(expected))
            assert pages == expected
        assert self.dialog == (scenario in ("no-node", "no-svc"))
        if scenario in ("no-node", "no-svc"):
            assert not self.model.commands
        print(self.family, scenario, start, count, "OK")


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("os", type=Path)
    cli.add_argument("family", choices=["cm", "cx"])
    cli.add_argument("image", type=Path)
    cli.add_argument("elf", type=Path)
    cli.add_argument("--wire", type=Path, help="optional local two-page replay file")
    args = cli.parse_args()
    with args.image.open("rb") as f:
        app = Link(args.elf, args.os, f, args.family)
        app.run(65534, 2)
        if args.wire:
            args.wire.write_text(
                json.dumps({"start": 65534, "to_pc": app.to_pc, "to_calc": app.to_calc})
            )
        app.run(42816, 2, "status")
        app.run(0, 3)
        app.run(63, 2)
        app.run(65535, 1)
        app.run(65536, 1, "invalid")
        app.run(65535, 2, "invalid")
        app.run(0, 0, "invalid")
        app.run(1, 0xFFFFFFFF, "invalid")
        for scenario in (
            "stop",
            "stop-early",
            "bad-mode",
            "timeout",
            "bad-ack",
            "no-node",
            "write-error",
            "read-fault",
        ):
            app.run(32, 2, scenario)
        app.run(32, 2, "small" if args.family == "cm" else "no-svc")


if __name__ == "__main__":
    main()
