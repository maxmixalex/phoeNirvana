"""Run both private FlashFX loops on ARM926. No physical NAND is used."""

import random
import struct
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import unicorn as un
from resident_fast import CM_ECC, Ecc, install_cm_poll, install_ecc_words
from resident_pages import BASE, private_pages
from unicorn import arm_const as arm


def check_ecc(original: bytes, patched: bytearray, profile: Ecc) -> None:
    pages = private_pages(patched, profile != CM_ECC)
    ram = profile.ram
    stack = ram + 0x10000
    buf = ram + 0x30000

    def make(data: bytes | bytearray) -> un.Uc:
        cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
        cpu.mem_map(ram, 0x101000)
        for pc in (profile.helper, profile.loop, profile.parity):
            page = pc & -4096
            offset = pages.get(page, page - BASE)
            cpu.mem_map(page, 4096)
            cpu.mem_write(page, bytes(data[offset : offset + 4096]))
        return cpu

    models = make(original), make(patched)
    rng = random.Random(51)

    def run(cpu: un.Uc, addr: int, data: bytes) -> tuple[bytes, list[int]]:
        cpu.mem_write(addr, data)
        cpu.mem_write(stack - 32, b"!" * 32)
        cpu.mem_write(stack - 12, struct.pack("<I", addr))
        cpu.reg_write(arm.UC_ARM_REG_R11, stack)
        cpu.reg_write(arm.UC_ARM_REG_SP, stack - 48)
        cpu.emu_start(profile.loop, profile.loop + 160, count=2000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == profile.loop + 160
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == stack - 48
        regs = [
            arm.UC_ARM_REG_SP,
            arm.UC_ARM_REG_LR,
            *range(arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R12 + 1),
        ]
        return bytes(cpu.mem_read(stack - 32, 32)), [cpu.reg_read(i) for i in regs]

    hits = []
    models[1].hook_add(
        un.UC_HOOK_CODE,
        lambda *_: hits.append(1),
        begin=profile.helper + 48,
        end=profile.helper + 48,
    )
    for k in range(2048):
        data = (1 << k).to_bytes(256, "little")
        assert run(models[0], buf, data) == run(models[1], buf, data)
    assert hits
    for addr, fast in ((ram + 0xFF35C, True), (ram + 0xFFF00, True), (ram + 0xFFF04, False)):
        hits.clear()
        data = rng.randbytes(256)
        assert run(models[0], addr, data) == run(models[1], addr, data)
        assert bool(hits) == fast
    for k in range(512):
        data = rng.randbytes(256)
        addr = buf + (k % 4)
        assert run(models[0], addr, data) == run(models[1], addr, data)
    print(
        "ECC matches original ARM results and ABI for all 2048 individual bits and 512 mixed blocks"
    )


def check_cm_poll(patched: bytearray) -> None:
    """Exercise the imported gateway before and after the TTBR switch."""
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x1800000)
    cpu.mem_write(0x11538000, bytes(patched[0x1538000:0x1543000]))
    for page in (0x90000000, 0x90060000, 0x900D0000, 0xDC000000):
        cpu.mem_map(page, 4096)

    def put(addr: int, *data: int) -> None:
        cpu.mem_write(addr, struct.pack(f"<{len(data)}I", *data))

    stop, stack = 0x1153BF00, 0x110FFF00
    window = 0x1153BA50
    put(stop, 0xEAFFFFFE)
    # Real private table and a mapped private stack. The poll must execute
    # with supervisor read-only device pages before we grant a switch.
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
    cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 2, 0, 0, 0, 0x1153C000))
    cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 3, 0, 0, 0, 1))
    cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, 0x5127F))

    def due(now: int, irq: int = 0, fiq: int = 0, charge: int = 0, enabled: int = 1) -> bool:
        put(0x90000154, charge)
        put(0x900D0024, now)
        put(0xDC000000, irq, fiq)
        put(window, enabled)
        cpu.reg_write(arm.UC_ARM_REG_SP, stack)
        cpu.reg_write(arm.UC_ARM_REG_LR, stop)
        cpu.emu_start(0x11539888, 0x1153989C, count=40)
        pc = cpu.reg_read(arm.UC_ARM_REG_PC)
        if pc != 0x1153989C:
            assert pc == stop
        return bool(pc == 0x1153989C)

    assert not due(20, irq=1, enabled=0)
    assert due(40, irq=2)
    assert not due(39)
    assert due(39, fiq=4)
    assert not due(38)
    assert due(38, charge=8)
    assert not due((39 - 255) & 0xFFFF)
    assert due((39 - 256) & 0xFFFF)

    # On every enabled charger grant the original native veto must still
    # run BEFORE an animation update or any reopening of the IRQ window.
    native = 0xA4004000
    cpu.mem_map(native, 0x4000)
    for section in (*range(0x100, 0x118), 0x900):
        put(native + 4 * section, (section << 20) | 0xC02)
    task = 0x11702000
    put(0x1149A060, task, 0, task)
    put(task + 12, 0x5441534B)
    put(0x11539A38, 1, 0)
    put(window, 1, 0x11708004, native, 3, 0x5107F, task, 10, 0)
    put(0x11713014, 0x11715F5C, 0x31414743)
    put(0x11715F5C, 0x31574F50)
    put(0x90060000, 390000000, 100000000, 3)
    guard, tick, wd = 0x11713010, 0x116D5BC8, 0x10338EE4
    calls = []

    def observe(c: un.Uc, pc: int, n: int, user: object) -> None:
        calls.append(pc)
        if pc == guard:
            c.reg_write(arm.UC_ARM_REG_R0, 0)

    for pc in (guard, tick, wd):
        cpu.hook_add(un.UC_HOOK_CODE, observe, begin=pc, end=pc)
        put(pc, 0xE12FFF1E)
    for phase, op in ((1, 5), (1, 5), (5, 1), (6, 2)):
        put(0x116D3000, 0x52424E50, phase)
        put(0x11539A0C, op)
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        put(0x90000154, 8)
        cpu.reg_write(arm.UC_ARM_REG_SP, stack)
        cpu.reg_write(arm.UC_ARM_REG_LR, stop)
        cpu.emu_start(0x11539888, stop, count=500)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop, hex(cpu.reg_read(arm.UC_ARM_REG_PC))
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == stack
        assert cpu.reg_read(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 2, 0, 0, 0)) == 0x1153C000
    assert calls == [guard, wd, tick, guard, tick, guard, tick, guard, tick], calls
    print("CM charging veto, IRQ/FIQ, timer wrap, mount and document ticks passed")


if __name__ == "__main__":
    root = Path(sys.argv[1]) / "cas"
    original = bytes(0x1543000 - (root / "guest-prefix.bin").stat().st_size) + b"".join(
        (root / f).read_bytes() for f in ("guest-prefix.bin", "resident.bin", "guest-suffix.bin")
    )
    patched = bytearray(original)
    pages = private_pages(patched, False)
    with TemporaryDirectory() as tmp:
        install_ecc_words(patched, pages, Path(tmp), cx=False)
        install_cm_poll(patched, Path(tmp))
    check_ecc(original, patched, CM_ECC)
    check_cm_poll(patched)
