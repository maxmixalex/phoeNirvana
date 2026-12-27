"""Exercise the stock CX IRQ window and watchdog call on the local private 6.4 image."""

import struct
import sys
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

import unicorn as un
from boot_layers import apply
from unicorn import arm_const as arm

from cx_guest.check_prefetch import stage_tags
from cx_guest.diagnostics import install
from cx_guest.mount_progress import COUNTS
from cx_guest.splash import lookup

BASE = 0x10000000
NATIVE = 0xA4004000
WINDOW = 0x1153B08C
REQUEST = 0x1153B000
WD = 0x90060000
TICK = 0x116C9000
POLL = 0x10337EC4
STOP = 0x11700100
STACK = 0x1170F000
TASK = 0x11702000


def verify(image: bytes, symbols: dict[str, int]) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x1800000)
    cpu.mem_write(BASE, image)
    for port in (WD, 0x900B0000, 0x900D0000, 0xC0000000):
        cpu.mem_map(port, 4096)
    cpu.mem_map(0x12800000, 0x26000)
    slot = 0x90030F00
    cpu.mem_map(0x90030000, 4096)
    cpu.mem_write(slot, b"?" * 64)

    def put(addr: int, *values: int) -> None:
        cpu.mem_write(addr, struct.pack(f"<{len(values)}I", *values))

    def word(addr: int) -> int:
        return int.from_bytes(cpu.mem_read(addr, 4), "little")

    # Exercise the resident-side predicate without impersonating a native
    # IRQ handler. Z means return to the resident without changing TTBR.
    vic = 0xDC000000
    cpu.mem_map(vic, 4096)

    def due(timer: int, irq: int = 0, fiq: int = 0, enabled: int = 1) -> bool:
        put(vic, irq, fiq)
        put(0x900D0024, timer)
        cpu.reg_write(arm.UC_ARM_REG_R0, enabled)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.emu_start(symbols["pnsg_window_due"], STOP, count=40)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        return not (cpu.reg_read(arm.UC_ARM_REG_CPSR) & (1 << 30))

    assert not due(98, irq=1, enabled=0)
    assert due(98, irq=1)
    assert not due(97)
    assert due(96, fiq=8)
    assert not due((96 - 255) & 0xFFFF)
    assert due((96 - 256) & 0xFFFF)
    assert not due((96 - 257) & 0xFFFF)
    put(0x900B0024, 0x1A1002)
    put(0x900D0024, 65535)
    put(0xC0000000, 14 << 2, 319, 239 << 16, 0, 0x12800000, 0x12800000, 0x92D)
    put(0x116E8A80, 0x52424E50, 1)  # PNBR mounting
    put(WINDOW, 1, 0, NATIVE, 3, 0x5107F, TASK, 10, 0)
    put(0x1153B07C, 0, 1)
    put(0x11430858, TASK, 0, TASK)
    put(0x11430C98, 0)
    put(0x11430D50, 0, 0)
    put(TASK + 12, 0x5441534B)
    ticks = []
    writes = []

    def tick(c: un.Uc, pc: int, size: int, user: object) -> None:
        assert c.reg_read(arm.UC_ARM_REG_CPSR) & 255 == 0xD3
        assert c.reg_read(arm.UC_ARM_REG_SP) & 7 == 0
        assert c.reg_read(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 2, 0, 0, 0)) == NATIVE
        ticks.append(pc)

    def write(c: un.Uc, kind: int, a: int, n: int, v: int, user: object) -> None:
        writes.append((a, n, v))

    for site in (POLL, TICK):
        cpu.hook_add(un.UC_HOOK_CODE, tick, begin=site, end=site)
    cpu.hook_add(un.UC_HOOK_MEM_WRITE, write, begin=WD, end=WD + 4095)

    def run(op: int = 5, ttbr: int = NATIVE) -> None:
        put(REQUEST + 8, op)
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 2, 0, 0, 0, ttbr))
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_R4, WINDOW)
        old = [cpu.reg_read(i) for i in range(arm.UC_ARM_REG_R4, arm.UC_ARM_REG_R11 + 1)]
        cpu.emu_start(
            symbols["pnsg_window_native"] if ttbr == NATIVE else symbols["mount_progress"],
            STOP,
            count=500000,
        )
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 255 == 0xD3
        assert old == [cpu.reg_read(i) for i in range(arm.UC_ARM_REG_R4, arm.UC_ARM_REG_R11 + 1)]
        assert word(WINDOW + 40) == 0

    put(WD, 390000000, 100000000, 3, 0, 0)
    for op in (1, 2, 3, 4, 6, 7, 8, 9):
        run(op)
    run(ttbr=0x116B0000)
    assert not ticks and not writes
    assert word(WINDOW + 36) == 8
    for left, control, expired in ((195000000, 3, 0), (1, 0, 0), (0, 3, 0), (1, 3, 1)):
        put(WD, 390000000, left, control, 0, expired)
        for _ in range(8):
            run()
    assert ticks == [TICK] * 32 and not writes
    assert word(0x116CA3C8) == 12
    ticks.clear()
    put(COUNTS, 0, 0)
    put(WD, 390000000, 194999999, 3, 0, 0)
    for _ in range(623):
        run()
    assert ticks.count(TICK) == 623 and ticks.count(POLL) == 4
    assert word(COUNTS) == 623 and word(COUNTS + 4) == 4
    assert writes == [(WD + 0xC00, 4, 0x1ACCE551), (WD, 4, 390000000), (WD + 0xC00, 4, 0)] * 4
    assert word(WINDOW + 36) == 663

    # Exercise the real filesystem call site with nonzero arguments. A draw
    # clobbers caller-saved registers. The callee must still see all four.
    def sample(stage: int) -> None:
        raw = struct.pack(
            "<14I",
            0x54534E50,
            0x00400001,
            1,
            1,
            *stage_tags(),
            stage,
            *([0] * 7),
        )
        crc = zlib.crc32(raw)
        cpu.mem_write(slot, raw + struct.pack("<II", crc, crc ^ 0xFFFFFFFF | 1))

    def read() -> tuple[int, ...]:
        raw = bytes(cpu.mem_read(slot, 64))
        r: tuple[int, ...] = struct.unpack("<16I", raw)
        assert r[14] == zlib.crc32(raw[:56]) and r[15] == (r[14] ^ 0xFFFFFFFF | 1)
        return r

    def execute(begin: int, end: int, mode: int = 0xD3) -> None:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, mode)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.emu_start(begin, end, count=900000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK

    # The optional snapshot is never part of PNOS. Only the fixed resource
    # request may read it. Check the short last span, EOF and a hostile path.
    data, length, query = 0x11500298, 206320, TASK + 512
    assert not any(cpu.mem_read(data, length + 4))
    cpu.mem_write(data + length - 4, b"TEST")
    put(query, 2, 1, 0, length - 4, 1024, length)
    for offset, name, count in (
        (length - 4, 0, 4),
        (length, 0, 0),
        (0, 1, -1),
        (length + 1, 0, -1),
    ):
        put(query + 12, offset)
        put(query + 24, name)
        cpu.reg_write(arm.UC_ARM_REG_R0, query)
        execute(symbols["local_resource"], STOP)
        result = cpu.reg_read(arm.UC_ARM_REG_R0)
        if count < 0:
            assert result != 0
        else:
            assert result == 0 and word(query + 280) == count
            if count:
                assert bytes(cpu.mem_read(query + 300, count)) == b"TEST"

    assert bytes(cpu.mem_read(slot, 64)) == b"?" * 64

    # Even with a corrupt/empty slot, a slow mount must have visible telemetry.
    def line() -> bytes:
        return b"".join(
            bytes(cpu.mem_read(0x12800000 + 2 * (240 * x + 154), 14)) for x in range(130, 190)
        )

    assert any(line())
    before = line()
    put(COUNTS, 640, 4)
    run()
    assert any(line()) and line() != before
    ticks.clear()
    for phase in (2, 4, 5, 5, 5, 5, 5, 6, 8, 5):
        put(0x116E8A84, phase)
        execute(symbols["pnsg_document_progress"], STOP)
    assert ticks == [POLL] * 4
    put(0x116E8A84, 1)
    sample(59)
    values = (0x789A, 0xBAAC, 0x1267, 0x10492B34)
    for reg, value in enumerate(values):
        cpu.reg_write(arm.UC_ARM_REG_R0 + reg, value)
    put(0x116CA3C8, 0)
    put(COUNTS, 0, 1)
    execute(0x116E0950, values[3])
    assert tuple(cpu.reg_read(arm.UC_ARM_REG_R0 + reg) for reg in range(4)) == values
    assert read()[6] == 60
    cpu.reg_write(arm.UC_ARM_REG_R0, 0xFFFFFFFF)
    execute(cpu.reg_read(arm.UC_ARM_REG_LR), 0x116E0954)
    assert read()[6] == 63 and not any(line())
    put(0x116E8A80 + 20, 0xFFFFFFFF, 0xFFFFE889)
    execute(0x116E08A4, 0x116E08A8)
    assert read()[6:8] == (57, 0x5501) and read()[11:13] == (0xFFFFFFFF, 0xFFFFE889)
    assert struct.unpack("<H", cpu.mem_read(0x12800000 + 2 * (240 * 79 + 120), 2))[0] != 0
    execute(0x103A26E4, 0x103A26E8)
    assert read()[6:8] == (57, 0x5501)  # retain first fatal error
    sample(62)
    put(0x113AA7D4, STOP, 0x10000C00, 0xD)
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD7)
    cpu.reg_write(arm.UC_ARM_REG_SPSR, 0x60000013)
    cpu.reg_write(arm.UC_ARM_REG_R0, 13)
    cpu.reg_write(arm.UC_ARM_REG_R3, 0xFEED)
    cpu.reg_write(arm.UC_ARM_REG_R4, 0xABCD)
    execute(0x103A26E4, 0x103A26E8, 0xD7)
    assert read()[6:14] == (
        56,
        0x540D,
        0xD,
        0x10000C00,
        0xFEED,
        0xABCD,
        STOP,
        0x60000013,
    )


if __name__ == "__main__":
    inputs = Path(sys.argv[1])
    target = bytearray((inputs / "cx.bin").read_bytes())
    part = inputs / "noncas"
    apply(target, (part / "guest.edits").read_bytes())
    for f in ("guest-prefix.bin", "resident.bin", "guest-suffix.bin"):
        target.extend((part / f).read_bytes())
    with TemporaryDirectory() as folder:
        install(target, Path(folder), inputs / "cm/pn_boot_font.private.h")
        try:
            install(target, Path(folder), inputs / "cm/pn_boot_font.private.h")
        except ValueError:
            pass
        else:
            raise AssertionError("double installation")
        verify(bytes(target), lookup(Path(folder) / "disk.elf"))
    print("CX mount arguments, bounded watchdog, W-panel error and retained diagnostics passed")
