"""Run the resident NTM against a scripted PL350. Never opens a NAND image."""

import random
import struct
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import unicorn as un
from cx_nand_wait import (
    ECC,
    WORDS,
    build_nand_wait,
    install_ecc_words,
    install_nand_wait,
)
from resident_pages import private_pages
from unicorn import arm_const as arm

IFACE = 0x113875A4
STACK = 0x130FB000
STOP = 0x13040000
DEV = 0x13000000
BUF = 0x13030000
CLOCK = 0x113F4084
WP = 0x8FFF1204
STATUS = 0x81000380
READ0 = 0x81000000
READ = 0x10461748
SPARE = 0x104619C4
PROGRAM = 0x10461C48
ERASE = 0x10462048
PROBE = 0x1045FD20
CHECK = 0x104611E8
DATA = bytes(range(256)) * 9
OPS = {
    READ: (BUF, 2048, BUF + 2048, 64),
    SPARE: (BUF, 64),
    PROGRAM: (BUF, 2112),
    ERASE: (),
}


class Model:
    def __init__(self, resident: bytes, device: str) -> None:
        cpu = self.cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
        for begin, size in [
            (0x10000000, 0x1400000),
            (DEV, 0x104000),
            (0x81000000, 0x1000000),
            (0x8FFF1000, 4096),
        ]:
            cpu.mem_map(begin, size)
        # Copy the driver's code, descriptor table and diagnostic counter stub.
        for va, off, pages in [
            (0x103B0000, 0xA000, 4),
            (0x10433000, 0xE000, 96),
            (0x104C0000, 0x6E000, 3),
            (0x10AD8000, 0x72000, 8),
            (0x13103000, 0x14A000, 1),
        ]:
            cpu.mem_write(va, resident[off : off + pages * 4096])
        self.put(0x11387594, 10000)
        self.put(IFACE, 0x8FFF1000, READ0, 1, 0x13010000, 0x13020000, 0x104616D4)
        self.put(DEV + 56, IFACE)
        self.id = bytes.fromhex(device)
        self.signature = bytes(4)
        self.trace: list[tuple[int, int, int]] = []
        cpu.hook_add(
            un.UC_HOOK_MEM_READ | un.UC_HOOK_MEM_WRITE,
            self.observe,
            begin=0x81000000,
            end=0x8FFF1FFF,
        )
        cpu.hook_add(un.UC_HOOK_MEM_READ, self.tick, begin=CLOCK, end=CLOCK)
        self.desc = 0
        self.ids: list[int] = []
        self.status = self.delay = self.samples = self.transfers = 0
        self.moving = False
        assert self.run(PROBE) == 1
        self.desc = self.word(self.word(DEV + 8) + 4)
        assert self.word(self.desc) == 0x00400800

    def put(self, addr: int, *values: int) -> None:
        self.cpu.mem_write(addr, struct.pack(f"<{len(values)}I", *values))

    def word(self, addr: int) -> int:
        return int.from_bytes(self.cpu.mem_read(addr, 4), "little")

    def tick(self, c: un.Uc, typ: int, addr: int, n: int, v: int, user: object) -> None:
        if self.moving:
            self.put(addr, self.word(addr) + 1)

    def observe(self, c: un.Uc, typ: int, addr: int, n: int, v: int, user: object) -> None:
        if typ == un.UC_MEM_READ:
            assert addr == 0x81280000
            if n == 4:
                v = 0x74110000 + self.transfers
                self.transfers += 1
            elif self.ids:
                v = self.ids.pop(0)
            else:
                self.samples += 1
                v = (
                    0x40
                    if self.signature == b"ONFI" and self.samples <= 2
                    else (0 if self.samples <= self.delay else self.status)
                )
            self.put(addr, v)
        elif addr == 0x81200480:
            self.ids = list(self.id if v == 0 else self.signature)
        self.trace.append((addr, -n if typ == un.UC_MEM_READ else n, v))

    def run(
        self,
        op: int,
        status: int = 64,
        delay: int = 0,
        moving: bool = False,
        mode: int = 0xD3,
    ) -> int:
        cpu = self.cpu
        self.samples = self.transfers = 0
        self.ids.clear()
        self.status, self.delay, self.moving = status, delay, moving
        self.trace.clear()
        cpu.mem_write(BUF, DATA)
        args = (DEV, 1) if op == PROBE else (IFACE, self.desc, 0x6800000, *OPS.get(op, ()))
        cpu.reg_write(arm.UC_ARM_REG_CPSR, mode)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        for i, value in enumerate(args[:4]):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, value)
        self.put(STACK, *args[4:])
        saved = range(arm.UC_ARM_REG_R4, arm.UC_ARM_REG_R11 + 1)
        before = [cpu.reg_read(i) for i in saved]
        cpu.emu_start(op, STOP, count=20_000_000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 255 == mode
        assert before == [cpu.reg_read(i) for i in saved]
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    def buffer(self) -> bytes:
        return bytes(self.cpu.mem_read(BUF, len(DATA)))


def verify(original: bytes, patched: bytes, device: str) -> None:
    before, after = Model(original, device), Model(patched, device)
    assert before.trace == after.trace
    for op in OPS:
        for delay in (0, 5):
            for status in (0x40, 0xC0, 0x41, 0xC1):
                expected = 1 if op in (READ, SPARE) else 0x40
                assert before.run(op, status, delay) == after.run(op, status, delay) == expected
                assert before.trace == after.trace and before.buffer() == after.buffer()
                assert after.samples == delay + 2
    for status in (0x40, 0xC0, 0x41, 0xC1):
        assert before.run(CHECK, status) == after.run(CHECK, status) == status ^ 0x40
    # While busy the original code can return stale FIFO data as success.
    for op in (READ, SPARE):
        assert before.run(op, 0, moving=True) == 1 and before.transfers
    for op in OPS:
        for moving in (False, True):
            assert after.run(op, 0x80, moving=moving, mode=0x13) == 0
            assert after.samples == (5 if moving else 65536 + 1)
            if op in (READ, SPARE):
                assert after.transfers == 0 and after.buffer() == DATA
                assert all(a != READ0 for a, n, v in after.trace)
            else:
                assert [v for a, n, v in after.trace if a == WP] == [1, 0]
    # Reset completes and the ONFI signature is present, but the parameter
    # page times out. Never fall back to a successful generic ID probe.
    before.signature = after.signature = b"ONFI"
    assert before.run(PROBE, 0, moving=True) == 1
    assert after.run(PROBE, 0, moving=True) == 0 and after.samples == 7
    print(
        device,
        "identical ready traces, IRQ and WP restored, stuck and expired waits bounded",
    )


def check_ecc(original: bytes, patched: bytes) -> None:
    models = (Model(original, "98a18015"), Model(patched, "98a18015"))
    rng = random.Random(51)

    def run(model: Model, addr: int, data: bytes) -> tuple[bytes, list[int]]:
        cpu = model.cpu
        cpu.mem_write(addr, data)
        cpu.mem_write(STACK - 32, b"!" * 32)
        model.put(STACK - 12, addr)
        cpu.reg_write(arm.UC_ARM_REG_R11, STACK)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK - 48)
        cpu.emu_start(ECC, ECC + 160, count=2000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == ECC + 160
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK - 48
        regs = [
            arm.UC_ARM_REG_SP,
            arm.UC_ARM_REG_LR,
            *range(arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R12 + 1),
        ]
        return bytes(cpu.mem_read(STACK - 32, 32)), [cpu.reg_read(i) for i in regs]

    hits = []
    models[1].cpu.hook_add(
        un.UC_HOOK_CODE, lambda *_: hits.append(1), begin=WORDS + 48, end=WORDS + 48
    )
    for k in range(2048):
        data = (1 << k).to_bytes(256, "little")
        assert run(models[0], BUF, data) == run(models[1], BUF, data)
    assert hits
    for addr, fast in ((DEV + 0xFF35C, True), (DEV + 0xFFF00, True), (DEV + 0xFFF04, False)):
        hits.clear()
        data = rng.randbytes(256)
        assert run(models[0], addr, data) == run(models[1], addr, data)
        assert bool(hits) == fast
    for k in range(512):
        data = rng.randbytes(256)
        addr = BUF + (k % 4)
        assert run(models[0], addr, data) == run(models[1], addr, data)
    print(
        "ECC matches original ARM results and ABI for all 2048 individual bits and 512 mixed blocks"
    )


if __name__ == "__main__":
    original = (Path(sys.argv[1]) / "noncas/resident.bin").read_bytes()
    full = bytearray(0x1540000) + original
    with TemporaryDirectory() as td:
        install_nand_wait(
            full,
            private_pages(full, True),
            build_nand_wait(
                Path(__file__).resolve().parents[2] / "src/cx64_boot/cx_nand_wait.S",
                Path(td),
            ),
        )
        install_ecc_words(full, private_pages(full, True), Path(td))
    check_ecc(original, bytes(full[0x1540000:]))
    for name in ("98a18015", "eca10015"):
        verify(original, bytes(full[0x1540000:]), name)
