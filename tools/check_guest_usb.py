"""Replay the 6.4 root-hub path from both packaged guests, without a USB device."""

import struct

import unicorn as uc
from unicorn import arm_const as arm


def check_usb_host(cpu: uc.Uc, noncas: bool) -> None:
    # Use isolated fake objects, leaving the real guest code and vectors alone.
    delta = 0 if noncas else 0x67DA4
    host, table, methods, ready = 0x11FA0000, 0x11FA1000, 0x11FA1100, 0x11FA1200
    request, pipe, dev, out = 0x11FA2000, 0x11FA2100, 0x11FA2200, 0x11FA2300
    stack, done = 0x11FA8000, 0x11FA3000
    descriptor = host + 0x24

    def put(addr: int, *values: int) -> None:
        cpu.mem_write(addr, struct.pack(f"<{len(values)}I", *values))

    def run(start: int, stop: int, *args: int) -> None:
        cpu.reg_write(arm.UC_ARM_REG_SP, stack)
        cpu.reg_write(arm.UC_ARM_REG_LR, done)
        for i, value in enumerate(args):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, value)
        cpu.emu_start(start, stop, count=300)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop, (
            hex(start),
            hex(stop),
            hex(cpu.reg_read(arm.UC_ARM_REG_PC)),
        )

    def submit(kind: int, value: int, index: int, length: int, stop: int) -> None:
        cpu.mem_write(
            request + 41, kind.to_bytes(2, "big") + struct.pack("<3H", value, index, length)
        )
        run(0x10A11324 + delta, stop, request)

    put(ready, 0xE3A00001, 0xE12FFF1E)  # host operational
    put(methods + 24, ready)
    put(table, done, done + 4, done + 8)
    put(request, pipe, 0, out)
    put(out, out + 4)
    put(pipe + 4, dev)
    put(dev, host)
    put(host + 8, methods)
    init = 0x10A11BEC + delta
    run(init, done, host + 12, table, 0, host)
    assert not any(cpu.mem_read(host + 24, 12))
    for ports in (0, 1):
        cpu.mem_write(host + 12, bytes(24))
        put(descriptor, 0x002B00C8 | ports << 8)
        run(init, 0x10477428 if noncas else 0x10478448, host + 12, table, descriptor, host)
        assert cpu.mem_read(host + 24, 12) == struct.pack("<3I", table, descriptor, host)
        # Stop just before the original copy. Empty hubs have a nine-byte descriptor.
        submit(0xA006, 0x2900, 0, 32, 0x10A11620 + delta)
        header = cpu.mem_read(cpu.reg_read(arm.UC_ARM_REG_R1), 3)
        assert header == bytes((9 + ports * 2, 0x29, ports))
        assert cpu.reg_read(arm.UC_ARM_REG_R2) == header[0]
        for port in (1, 2):
            rejected = 0x10A113D4 + delta
            for op in (1, 3):  # CLEAR_FEATURE, SET_FEATURE(PORT_POWER)
                submit(0x2300 | op, 8, port, 0, done if port <= ports else rejected)
                if port <= ports:
                    args = tuple(cpu.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(4))
                    assert args == (host, port, 8, int(op == 3))
            submit(0xA300, 0, port, 4, done + 4 if port <= ports else rejected)

    board = 0x109E1EDC if noncas else 0x10A49C80
    for i, base in enumerate((0xB0000000, 0xB4000000)):
        cpu.mem_map(base, 4096)
        put(base + 0x148, 0x140)
        run(board, done, i)
        assert cpu.mem_read(base + 0x148, 4) == struct.pack("<I", 0x144)
        assert not any(cpu.mem_read(base + 0x18, 4))
    for status in (0x1120, 0xF20, 0x120, 0x1320):
        for base in (0xB0000000, 0xB4000000):
            put(base + 0x1A4, status)
        ended = status >> 12 & 1
        for offset, result in ((0x28, 1 - ended), (0x40, ended), (0x54, status >> 9 & 1)):
            run(board + offset, done)
            assert cpu.reg_read(arm.UC_ARM_REG_R0) == result
    for offset in (0xC8, 0x11C, 0x174):
        run(board + offset, done)
    bus = 0x10489C58 if noncas else 0x1048AC78
    for offset in (0x24, 0x88, 0xA8):
        run(bus + offset, bus + offset + 20)
    for base in (0xB0000000, 0xB4000000):
        assert not any(cpu.mem_read(base + 0x80, 4))
        assert cpu.mem_read(base + 0x1A4, 4) == struct.pack("<I", 0x1320)

    _check_usb_power(cpu, noncas)


def _check_usb_power(cpu: uc.Uc, noncas: bool) -> None:
    """Start with both ports gated, unlike a connected stock snapshot."""
    base, done = 0x900B0000, 0x11FA3000
    cpu.mem_map(0x900A0000, 0x1000)
    cpu.mem_map(base, 0x1000)
    cpu.mem_map(0x900D0000, 0x1000)
    cpu.mem_write(0x900A0000, struct.pack("<I", 0x101))
    closed_bus, closed_power = 0x8400A7D, 0xC1C
    cpu.mem_write(base + 0x18, struct.pack("<5I", closed_bus, 0, closed_power, 0, 0x110))

    def call(pc: int, port: int, state: int = 0) -> int:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x53)
        cpu.reg_write(arm.UC_ARM_REG_SP, 0x11FA8000)
        cpu.reg_write(arm.UC_ARM_REG_LR, done)
        cpu.reg_write(arm.UC_ARM_REG_R0, port)
        cpu.reg_write(arm.UC_ARM_REG_R1, state)
        cpu.emu_start(pc, done, count=10001000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == done
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 255 == 0x53
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    # The same PL022 controller and PMU input exist on CM and CX. Check
    # actual service entry points, write order and untouched clock bits.
    from guest_io import CLOSE, ON, OPEN

    other = 0x900A0004

    def read(a: int) -> int:
        return int.from_bytes(cpu.mem_read(a, 4), "little")

    writes: list[int] = []

    def write_hook(
        em: uc.Uc, access: int, address: int, size: int, value: int, data: object
    ) -> None:
        writes.append(address)

    hook = cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write_hook, begin=other, end=base + 0x28)
    cpu.mem_write(other, struct.pack("<I", 0x5432F841))
    initial = read(other)
    call(OPEN, 0)
    assert (
        writes == [base + 0x18, other]
        and read(other) == initial & ~0x800
        and read(base + 0x18) == closed_bus & ~1
    )
    writes.clear()
    call(CLOSE, 0)
    assert (
        writes == [other, base + 0x18]
        and read(other) == initial
        and read(base + 0x18) == closed_bus
    )
    cpu.hook_del(hook)
    for value in (0x110, 0x100, 0x110):
        cpu.mem_write(base + 0x28, struct.pack("<I", value))
        assert call(ON, 0) == (value >> 4) & 1

    for port in (0, 1):
        assert call(0x10001EE0, port) == 2
        power = 4 << port
        cpu.mem_write(base + 0x28, struct.pack("<I", 0x110 | power))
        opened = (power | (power << 8), power, 0)
        for state in (0, 1, 0, 2):
            assert call(0x10001F10, port, state) == 0
            assert call(0x10001EE0, port) == state
            bus, core = struct.unpack("<I4xI", cpu.mem_read(base + 0x18, 12))
            assert bus == (closed_bus if state else closed_bus & ~(power << 3))
            assert core == closed_power & ~opened[state]
        cpu.mem_write(base + 0x28, struct.pack("<I", 0x110))
    if noncas:
        before = bytes(cpu.mem_read(base + 0x18, 12))
        assert call(0x10001F10, 0) == 0xFFFFFF92
        assert cpu.mem_read(base + 0x18, 12) == before
