"""Run both private FlashFX loops on ARM926. No physical NAND is used."""

import random
import struct
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import unicorn as un
from resident_fast import (
    CM_ECC,
    CM_LOOPS,
    CX_ECC,
    CX_LOOPS,
    Ecc,
    Fifo,
    Loops,
    install_cm_poll,
    install_resident_fast,
)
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


def check_loops(original: bytes, patched: bytearray, *, cx: bool) -> None:
    """Compare both linked service images against each original ARM926 routine."""
    pages = private_pages(patched, cx)
    profile = CX_LOOPS if cx else CM_LOOPS
    ram = CX_ECC.ram if cx else CM_ECC.ram
    stack, buf, stop = ram + 0x10000, ram + 0x20000, ram + 0x40000
    rng = random.Random(53)
    regs = [
        arm.UC_ARM_REG_SP,
        arm.UC_ARM_REG_LR,
        arm.UC_ARM_REG_CPSR,
        *range(arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R12 + 1),
    ]
    code_pages = {profile.hamming & -4096, profile.lock & -4096}
    for pc in (
        profile.read_fifo,
        profile.groups,
        profile.interleave,
        *(op.address for op in profile.writes),
    ):
        code_pages.add(pc & -4096)
    code_pages.add((profile.interleave + 415) & -4096)
    for pc in profile.copies:
        code_pages.update((pc & -4096, (pc + 0x5BF) & -4096))

    def make(data: bytes | bytearray) -> un.Uc:
        cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
        cpu.mem_map(ram, 0x41000)
        for page in code_pages:
            offset = pages[page]
            cpu.mem_map(page, 4096)
            cpu.mem_write(page, bytes(data[offset : offset + 4096]))
        return cpu

    before, after = make(original), make(patched)

    def run(pc: int, *args: int) -> int:
        def execute(cpu: un.Uc) -> list[int]:
            cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
            cpu.reg_write(arm.UC_ARM_REG_SP, stack)
            cpu.reg_write(arm.UC_ARM_REG_LR, stop)
            for i in range(13):
                cpu.reg_write(arm.UC_ARM_REG_R0 + i, args[i] if i < len(args) else i * 257)
            cpu.emu_start(pc, stop, count=180000)
            assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop
            return [cpu.reg_read(r) for r in regs]

        actual = execute(after)
        assert actual == execute(before), (hex(pc), args)
        return actual[3]

    # Read-modify-write edges, both directions of overlap and full 4-sector transactions.
    data = rng.randbytes(16640)
    for pc in profile.copies:
        for n in (*range(18), 31, 32, 33, 35, 36, 63, 64, 65, 67, 2047, 2048, 8192):
            for dst, src in (
                (32, 8320),
                (33, 8321),
                (34, 8322),
                (35, 8323),
                (32, 8323),
                (36, 32),
                (32, 36),
                (32, 32),
            ):
                for cpu in (before, after):
                    cpu.mem_write(buf, data)
                assert run(pc, buf + dst, buf + src, n) == buf + dst
                assert after.mem_read(buf, len(data)) == before.mem_read(buf, len(data))

    for n in (0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 32, 64, 256):
        for case in range(256 if n == 1 else 8):
            block = bytes([case]) if n == 1 else rng.randbytes(n)
            for cpu in (before, after):
                cpu.mem_write(buf + 1, block)
            run(profile.hamming, buf + 1, n, rng.getrandbits(32))

    off = pages[profile.lock & -4096] + profile.lock % 4096
    base = struct.unpack_from("<I", original, off + 32)[0]
    slots = b"".join(struct.pack("<III", i, 1, 1) for i in range(128))
    for cpu in (before, after):
        cpu.mem_write(base, slots)
    for i in range(129):
        assert run(profile.lock | 1, i) == (base + 12 * i if i < 128 else 0)
    # Exercise every possible byte in each lane alone and in random pairs.
    # The original writes the high byte first, observable with aliased outputs.
    for x in range(256):
        for a, b, alias in ((0, x, 0), (x, 0, 0), (x, rng.randrange(256), x & 1)):
            for cpu in (before, after):
                cpu.mem_write(buf, b"----")
            run(profile.interleave, a, b, buf + 1, buf + 2 - alias)
            assert before.mem_read(buf, 4) == after.mem_read(buf, 4)

    check_fifo(before, after, profile, buf, stack)
    check_groups(before, after, profile.groups, buf, stack)
    print("Forward copies, ECC, dirty group visits, PIO traces and locks match the original ARM")


def check_fifo(before: un.Uc, after: un.Uc, profile: Loops, buf: int, stack: int) -> None:
    """Check every FIFO access. Only the unmodified epilogue sends the commit word."""
    port = 0x81280000
    page = bytes(range(256)) * 9

    def trace(cpu: un.Uc, words: int, writer: Fifo | None) -> tuple[list[int], bytes]:
        data: list[int] = []

        def access(c: un.Uc, kind: int, addr: int, size: int, value: int, userdata: object) -> None:
            assert addr == port and size == 4
            if kind == un.UC_MEM_READ:
                assert not writer
                value = len(data) + 0x100
                c.mem_write(port, struct.pack("<I", value))
            else:
                assert writer
            data.append(value)

        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        cpu.reg_write(arm.UC_ARM_REG_SP, stack - 64)
        cpu.reg_write(arm.UC_ARM_REG_R11, stack)
        cpu.mem_write(stack - 64, bytes(80))
        cpu.mem_write(buf, page)
        if writer:
            start = writer.address
            end = start + (72 if writer.port else 44)
            if writer.port:
                for off, n in ((-36, buf), (-writer.port, port), (4, words)):
                    cpu.mem_write(stack + off, struct.pack("<I", n))
            else:
                cpu.reg_write(arm.UC_ARM_REG_R5, port)
                cpu.reg_write(arm.UC_ARM_REG_R6, buf)
                cpu.reg_write(arm.UC_ARM_REG_R7, words)
        else:
            start = profile.read_fifo
            end = start + 44
            cpu.reg_write(arm.UC_ARM_REG_R5, buf)
            cpu.reg_write(arm.UC_ARM_REG_R6, words)
            cpu.reg_write(arm.UC_ARM_REG_R7, port)
        hook = cpu.hook_add(
            un.UC_HOOK_MEM_READ | un.UC_HOOK_MEM_WRITE, access, begin=port, end=port + 4095
        )
        cpu.emu_start(start, end, count=20000)
        cpu.hook_del(hook)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end
        assert len(data) == words - int(bool(writer))
        if writer:
            index = (
                int.from_bytes(cpu.mem_read(stack - writer.slot, 4), "little")
                if writer.port
                else cpu.reg_read(arm.UC_ARM_REG_R4)
            )
            assert index == words - 1
        return data, bytes(cpu.mem_read(buf, len(page)))

    for cpu in before, after:
        cpu.mem_map(port, 4096)
    for words in (0, 1, 2, 3, 4, 15, 16, 17, 512, 528):
        assert trace(before, words, None) == trace(after, words, None)
        if words:
            for writer in profile.writes:
                assert trace(before, words, writer) == trace(after, words, writer)


def check_groups(before: un.Uc, after: un.Uc, start: int, buf: int, fp: int) -> None:
    """Preserve dirty callback count, order, offsets, flags and partial final groups."""

    def run(cpu: un.Uc, flags: bytes, count: int) -> tuple[list[int], bytes, int, int]:
        slots: list[int] = []

        def local(offset: int) -> int:
            return int.from_bytes(cpu.mem_read(fp - offset, 4), "little")

        def visit(c: un.Uc, pc: int, size: int, user_data: object) -> None:
            assert local(16) == buf + local(40) // 4
            slots.append(local(40) + local(36))
            # Clobber the same volatile scratch registers available to the handler.
            for n in (0, 1, 2, 3, 12):
                c.reg_write(arm.UC_ARM_REG_R0 + n, n + 1)
            c.reg_write(arm.UC_ARM_REG_PC, start + 204)

        cpu.mem_write(buf, flags)
        cpu.mem_write(fp - 64, bytes(64))
        cpu.mem_write(fp - 44, struct.pack("<I", count))
        cpu.mem_write(fp - 16, struct.pack("<I", buf))
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        cpu.reg_write(arm.UC_ARM_REG_R11, fp)
        hook = cpu.hook_add(un.UC_HOOK_CODE, visit, begin=start + 36, end=start + 36)
        cpu.emu_start(start, start + 288, count=100000)
        cpu.hook_del(hook)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == start + 288
        return slots, bytes(cpu.mem_read(buf, len(flags))), local(16), local(40)

    flags = bytes([0, 170, 0, 1, 85]) + bytes(range(256))
    for n in (0, 1, 6, 8, 9, 12, 13, 16, 18, 21, len(flags) * 4):
        assert run(before, flags, n) == run(after, flags, n)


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
        install_resident_fast(patched, pages, Path(tmp), cx=False)
        install_cm_poll(patched, Path(tmp))
    check_ecc(original, patched, CM_ECC)
    check_cm_poll(patched)
    check_loops(original, patched, cx=False)
