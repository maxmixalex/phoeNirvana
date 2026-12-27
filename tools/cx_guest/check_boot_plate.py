"""Replay the paired LDF copy, VCOMP and first real UI handoff on ARM926."""

import struct
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import unicorn as un
from boot_layers import apply
from guest_memory import FLIP
from guest_memory import FRONT as FIRST
from unicorn import arm_const as arm

from cx_guest.boot import BASE
from cx_guest.display import DISPLAY, LDF_COPY, NDLESS_PROBE, install_display

LCD, TIMER = 0xC0000000, 0x900D0024
STAGE, TICK, TASK = 0x116CA3C8, 0x116C9000, 0x11362B44
FRONT, UI, LDF = 0x12200010, 0x12300010, 0x12400010
STACK, DONE = 0x1280FF00, 0x12800000
FRAME_BYTES = 320 * 240 * 2


def verify(image: bytes, columns: bool) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x1800000)
    cpu.mem_write(BASE, image)
    for address in (LCD, TIMER & ~4095, 0x90030000):
        cpu.mem_map(address, 4096)
    cpu.mem_map(DONE, 0x10000)
    for address in (FRONT, UI, LDF):
        cpu.mem_map(address & ~4095, 0x26000)

    def word(address: int) -> int:
        return int.from_bytes(cpu.mem_read(address, 4), "little")

    def put(address: int, *values: int) -> None:
        cpu.mem_write(address, struct.pack(f"<{len(values)}I", *values))

    def run(pc: int, *args: int) -> None:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_LR, DONE)
        for n, value in enumerate(args):
            cpu.reg_write(arm.UC_ARM_REG_R0 + n, value)
        end = pc + 4 if pc == LDF_COPY else DONE
        cpu.emu_start(pc, end, count=3000000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 0xFF == 0x13

    def transfer() -> None:
        put(STACK, 0, TASK + 4)
        run(DISPLAY + 0x300, 0, UI, FRONT, FRAME_BYTES)
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == 0

    device, descriptor, cursor, command, tile = (DONE + i * 0x100 for i in range(1, 6))

    def request(op: int, xy: int = 0) -> None:
        put(command, op, 0, 0xFFFF, xy, tile)
        run(DISPLAY + 0x400, device, command)
        assert word(command + 8) == 0

    def frame() -> bytes:
        src = bytes(cpu.mem_read(FRONT, FRAME_BYTES))
        if not columns:
            return src
        return b"".join(
            src[2 * (x * 240 + y) : 2 * (x * 240 + y) + 2] for y in range(240) for x in range(320)
        )

    put(
        LCD,
        19 << 2,
        319 if columns else 239,
        (239 if columns else 319) << 16,
        0,
        FRONT,
        FRONT,
        0x392D,
    )
    put(TIMER, 65535)
    put(0x116E8A80, 0x52424E50, 5)
    put(TASK, TASK + 4, 0, UI, 0, FRAME_BYTES)
    # The live panel supplies a DMA-visible frame. Only the paired resource
    # on column hardware may receive the first-generation send callback.
    put(0x11500D04, 0x1A000006)
    put(0x1151B018, 0x10010838)
    put(0x1151B0E0, 0x1000)
    run(word(NDLESS_PROBE))
    assert word(0x11500D04) == 0x1A000006 and word(0x1151B0E0) == 0x1000
    put(0x1151B0E0, 0)
    run(word(NDLESS_PROBE))
    assert cpu.reg_read(arm.UC_ARM_REG_R0) == 1
    assert word(0x11500D04) == 0x1A000006
    assert word(0x1151B0E0) == (LCD + 16 if columns else 0)
    send = word(0x1151B018)
    if columns:
        assert DISPLAY <= send < DISPLAY + 0x1B00
        assert word(word(0x1151B0E0)) == FRONT
        selector, ssp, gate, bus = 0x90000094, 0x90040000, 0x900A0004, 0x900B0018
        for address in (selector, ssp, gate, bus):
            cpu.mem_map(address & ~4095, 4096)
        put(selector, 0xA3)
        put(gate, 0x824)
        put(bus, 0x101)
        put(ssp, 0xCF, 0, 0, 3, 40)
        # Repeat after a short program made only ten LCD accesses.
        put(0x11500E70, 0xE3A0300C)
        put(0x11500E98, 0x1151F25C)
        put(0x1151F25C, 2)
        put(tile, 0xF091)
        writes: list[tuple[int, int]] = []

        def trace(
            _cpu: un.Uc, _kind: int, address: int, _width: int, value: int, _data: object
        ) -> None:
            writes.append((address, value))

        hook = cpu.hook_add(un.UC_HOOK_MEM_WRITE, trace, begin=selector, end=bus)
        run(send, 0xB0, tile, 2)
        assert word(0x1151F25C) == 12
        assert writes == [
            (bus, 0x100),
            (gate, 0x24),
            (selector, 0x23),
            (ssp, 0xC8),
            (ssp + 8, 0xB0),
            (ssp + 8, 0x191),
            (ssp + 8, 0x1F0),
            (ssp + 4, 2),
            (ssp + 4, 0),
            (ssp, 0xCF),
            (selector, 0xA3),
            (gate, 0x824),
            (bus, 0x101),
        ]
        put(bus, 0x100)
        writes.clear()
        run(send, 0x36, tile, 1)
        assert not writes
        cpu.hook_del(hook)
        # The W compatibility exit changes axes before restoring PL111.
        # Its square frame must not reappear in the native layout.
        square, n = 0x114CC000, 320 * 320 * 2
        put(bus, 0x101)
        put(0x114FFF30, square | 0xFFA)
        cpu.mem_write(square, bytes([0x53]) * n)
        tail = word(square + n)
        run(send, 0xB0, tile, 2)
        assert word(square) == 0x53535353
        put(tile, 0xF011)
        run(send, 0xB0, tile, 2)
        assert not any(cpu.mem_read(square, n)) and word(square + n) == tail
    else:
        assert send == 0x10010838
    put(STAGE, 0, 0)
    run(TICK)
    assert word(STAGE) == 14 and word(STAGE + 4) == FRONT
    initial = frame()
    # Preserve the logo, moving bar and actual paired caption glyphs.
    for y, end in ((45, 115), (120, 127), (134, 147)):
        assert any(initial[y * 640 : end * 640])
    cpu.mem_write(LDF, b"\x1f\x00" * (FRAME_BYTES // 2))
    run(LDF_COPY, UI, LDF, FRAME_BYTES)
    plate = frame()
    assert plate[:640] == b"\x1f\x00" * 320 and not any(cpu.mem_read(UI, FRAME_BYTES))
    assert all(
        not original or original == value for original, value in zip(initial, plate, strict=True)
    )
    run(LDF_COPY, UI, LDF, FRAME_BYTES)
    assert frame() == plate
    center = (160 << 16 | 120) if columns else (120 << 16 | 160)
    park = (153 << 16 | 164) if columns else (164 << 16 | 153)
    logical = 120 << 16 | 160
    put(device + 28, descriptor)
    put(descriptor + 76, cursor)
    request(1001, logical)
    assert word(LCD + 0xC10) == center
    request(1004)
    assert word(LCD + 0xC10) == park and word(cursor) == logical
    transfer()
    assert frame() == plate and word(LCD + 0xC10) == park
    # The bar must advance even during a gap in filesystem callbacks.
    put(TIMER, 60000)
    transfer()
    animated = frame()
    assert (
        animated[: 640 * 120] == plate[: 640 * 120] and animated[640 * 127 :] == plate[640 * 127 :]
    )
    assert animated != plate
    positions: list[int] = []

    def watch(cpu: un.Uc, access: int, addr: int, size: int, value: int, ctx: object) -> None:
        positions.append(value)

    # Nest finishing does not mean Home has painted. Keep the clock parked,
    # the final caption visible and the pulse moving over blank transfers.
    for phase, stage in ((6, 15), (8, 16)):
        put(0x116E8A84, phase)
        run(TICK)
        assert word(STAGE) == stage
        last = frame()
        assert last[134 * 640 : 147 * 640] != animated[134 * 640 : 147 * 640]
        run(LDF_COPY, UI, LDF, FRAME_BYTES)
        transfer()
        assert word(LCD + 0xC10) == park and word(STAGE) == stage
        assert all(not a or a == b for a, b in zip(last, frame(), strict=True))
        # The clock animation can replace several tiles between VCOMPs.
        # Check the writes, not just the final position after the next transfer.
        hook = cpu.hook_add(un.UC_HOOK_MEM_WRITE, watch, begin=LCD + 0xC10, end=LCD + 0xC10)
        for index in range(1, 6):
            previous = word(LCD + 0xC00) >> 4 & 3
            request(1005)
            assert not word(LCD + 0xC00) & 1
            cpu.mem_write(tile, bytes([index * 0x11]) * 256)
            request(1002)
            request(1001, logical)
            request(1004)
            bank = word(LCD + 0xC00) >> 4 & 3
            assert bank == (previous + 1) % 4 and any(cpu.mem_read(LCD + 0x800 + bank * 256, 256))
            assert word(LCD + 0xC00) & 1 and word(LCD + 0xC10) == park
            assert word(cursor) == logical and word(cursor + 16) == tile
        cpu.hook_del(hook)
        assert not positions
        put(TIMER, word(TIMER) - 4915)
        run(TICK)
        animated = frame()
        assert animated != last
    # Even a single pixel at the very end relinquishes the entire frame.
    cpu.mem_write(UI + FRAME_BYTES - 2, b"\xff\xff")
    transfer()
    assert frame() == bytes(FRAME_BYTES - 2) + b"\xff\xff" and word(LCD + 0xC10) == center
    put(TIMER, 50000)
    run(TICK)
    assert word(STAGE) == 17 and frame() == bytes(FRAME_BYTES - 2) + b"\xff\xff"
    cpu.mem_write(UI + FRAME_BYTES - 2, b"\0\0")
    transfer()
    assert not any(frame())
    # Edge clipping, ordinary motion and centre coordinates still belong to the guest.
    request(1001, 42 << 16 | 0xFFFD)
    request(1002)
    assert word(LCD + 0xC14) == (3 << 8 if columns else 3)
    assert word(LCD + 0xC10) == (42 if columns else 42 << 16)
    request(1001, logical)
    request(1004)
    transfer()
    assert word(LCD + 0xC10) == center and not word(LCD + 0xC14)

    # Rotate a non-uniform UI and repair one direct write at the edge.
    # Repeated identical presentations must not touch the live surface.
    pixels = bytes(i % 251 for i in range(FRAME_BYTES))
    cpu.mem_write(UI, pixels)
    transfer()
    assert frame() == pixels
    written = 0

    def count(
        _cpu: un.Uc, _kind: int, _address: int, width: int, _value: int, _data: object
    ) -> None:
        nonlocal written
        written += width

    hook = cpu.hook_add(un.UC_HOOK_MEM_WRITE, count, begin=FRONT, end=FRONT + FRAME_BYTES - 1)
    transfer()
    assert written == 0
    cpu.mem_write(FRONT + FRAME_BYTES - 2, b"\xff\xff")
    transfer()
    cpu.hook_del(hook)
    assert written == 16 and frame() == pixels
    cpu.mem_write(UI, bytes(FRAME_BYTES))
    transfer()

    # VCOMP can release the screen while a final tick samples its timer.
    def release(*_: object) -> None:
        put(STAGE, 17)

    put(STAGE, 16)
    put(TIMER, 40000)
    hook = cpu.hook_add(un.UC_HOOK_MEM_READ, release, begin=TIMER, end=TIMER)
    run(TICK)
    cpu.hook_del(hook)
    assert word(STAGE) == 17 and not any(frame())

    # No new-base event yet. Coalesce the request instead of drawing
    # into either page. After LNBU the previous page is available.
    second, panel = 0x13EBE000, 0x113633D0
    cpu.mem_map(second, 320 * 320 * 2)
    put(FLIP, second, 0)
    put(panel, LCD, FIRST, FIRST)
    put(LCD + 16, FIRST, FIRST)
    put(LCD + 32, 0)
    put(TASK, TASK + 4, 0, UI, 0, FRAME_BYTES)
    put(0x10006DB8, 0xE12FFF1E)
    cpu.mem_write(FIRST, bytes(FRAME_BYTES))

    def present(base: int) -> None:
        put(STACK, 0, TASK + 4)
        run(DISPLAY + 0x300, 0, UI, base, FRAME_BYTES)
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == 0

    cpu.mem_write(UI, b"\x55" * FRAME_BYTES)
    present(FIRST)
    assert word(panel + 4) == word(panel + 8) == word(LCD + 16) == word(LCD + 20) == second
    assert word(LCD + 40) == 4 and not any(cpu.mem_read(FIRST, FRAME_BYTES))
    assert cpu.mem_read(second, FRAME_BYTES) == b"\x55" * FRAME_BYTES
    cpu.mem_write(UI, b"\xaa" * FRAME_BYTES)
    present(second)
    assert word(LCD + 16) == second and not any(cpu.mem_read(FIRST, FRAME_BYTES))
    put(LCD + 32, 4)
    present(second)
    assert word(panel + 4) == word(panel + 8) == word(LCD + 16) == word(LCD + 20) == FIRST
    assert cpu.mem_read(FIRST, FRAME_BYTES) == b"\xaa" * FRAME_BYTES
    assert cpu.mem_read(second, FRAME_BYTES) == b"\x55" * FRAME_BYTES


if __name__ == "__main__":
    inputs = Path(sys.argv[1])
    target = bytearray((inputs / "cx.bin").read_bytes())
    part = inputs / "noncas"
    apply(target, (part / "guest.edits").read_bytes())
    for f in ("guest-prefix.bin", "resident.bin", "guest-suffix.bin"):
        target.extend((part / f).read_bytes())
    with TemporaryDirectory() as folder:
        install_display(target, Path(folder), inputs / "cm/pn_boot_font.private.h")
        for columns in (False, True):
            verify(bytes(target), columns)
    print("CX row/W boot plate, caption, pulse, cursor and first UI transfer passed")
