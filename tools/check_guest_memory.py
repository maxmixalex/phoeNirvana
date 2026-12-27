"""Inspect one or more idle CX 6.4 non-CAS 64 MiB RAM dumps on the build host.

Only a disposable Unicorn copy runs the original guest heap functions.
A successful contiguous request at one snapshot is not a permanent guarantee.
"""

import argparse
import struct
from pathlib import Path

import unicorn as uc
from guest_memory import FLIP, FRONT, STAGE_PAGE, SURFACE_CODE
from unicorn import arm_const as arm

BASE = 0x10000000
END = BASE + (64 << 20)
STOP = 0x20000000


def check(path: Path, request: int) -> None:
    memory = path.read_bytes()
    if len(memory) != END - BASE:
        raise ValueError("expected a 64 MiB CX RAM dump")

    def word(address: int) -> int:
        return int(struct.unpack_from("<I", memory, address - BASE)[0])

    psmem = word(0x112C72A0)
    if psmem != 0x11418D60 or word(psmem + 20) != 0x44594E41:
        raise ValueError("expected 6.4.0.74 non-CAS PSMEM")
    if word(0x11430858) or word(0x11430860):
        raise ValueError("capture an idle guest before calling the allocator")

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, len(memory))
    cpu.mem_write(BASE, memory)
    cpu.mem_map(STOP, 65536)
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)

    def call(pc: int, arg: int = 0) -> int:
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.reg_write(arm.UC_ARM_REG_SP, STOP + 0xF000)
        cpu.reg_write(arm.UC_ARM_REG_R0, arg)
        cpu.emu_start(pc, STOP, count=250000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    def measure() -> tuple[int, int, int]:
        return call(0x101B6B04), call(0x101B6D58), call(0x101B6AA0, psmem)

    print(path)
    spans: list[tuple[int, int, str]] = []
    payload = available = 0
    for index in range(6):
        addr = 0x112B2AE8 + index * 0x58 if index < 5 else 0x11418E34
        assert word(addr + 12) == 0x50415254
        start, size, width, count, used = struct.unpack_from("<5I", memory, addr - BASE + 24)
        assert size // (width + 8) == count + used
        name = memory[addr - BASE + 16 : addr - BASE + 24].rstrip(b"\0").decode()
        spans.append((start, start + size, name))
        if index < 5:
            payload += width * (count + used)
            available += width * count
        else:
            assert name == "LogPart" and width == 256
            length, record = word(0x114161F0 + 28), word(0x114161F0 + 36)
            assert length // record < count + used
            print(f"Log slots {count + used}, queue capacity {length // record}")
    # USB child pools and the static 512-byte FBMEM already belong to other spans.
    for addr in (0x11418EFC, 0x11418DA4, 0x11418E70, 0x11418DE8, 0x11418F40, psmem, 0x11418EB8):
        assert word(addr + 20) == 0x44594E41
        start, size = word(addr + 32), word(addr + 36)
        name = memory[addr - BASE + 24 : addr - BASE + 32].rstrip(b"\0").decode()
        spans.append((start, start + size, name))
    # The OS display descriptor keeps a CPU pointer and its physical
    # PL111 base. Neither may alias an allocation, even for a 320² app.
    assert word(0x113633D0) == 0xC0000000
    back = word(FLIP)
    assert back == word(psmem + 32) + word(psmem + 36)
    assert back + 320 * 320 * 2 == 0x13EF0000
    assert word(0x113633D4) == word(0x113633D8) in (FRONT, back)
    spans.append((back, back + 320 * 320 * 2, "LCD pair"))
    for i in range(176, 240):
        addr = 0x13E00000 + (i << 12)
        desc = (addr & ~65535) | 0xFF9 if i >= 192 else addr | (0xFFA if addr >= back else 0xFFE)
        assert word(0x1138A000 + i * 4) == desc
    spans.extend(((FRONT, SURFACE_CODE, "LCD"), (SURFACE_CODE, STAGE_PAGE, "Handoff")))
    table = STAGE_PAGE - 1024
    for i in range(256):
        addr = (FRONT & ~0xFFFFF) + (i << 12)
        if i < 192:
            desc = (addr & ~65535) | 0xFFD
        else:
            desc = addr | (0xFFA if FRONT <= addr < SURFACE_CODE else 0xFFE)
        assert word(table + 4 * i) == desc
    prev = word(0x10429E34)
    print(f"{BASE:08x}..{prev:08x} {'Guest':10} {prev - BASE:9d}")
    for start, end, name in sorted(spans):
        assert prev <= start < end <= END
        if start > prev:
            print(f"{prev:08x}..{start:08x} {'Reserved':10} {start - prev:9d}")
        print(f"{start:08x}..{end:08x} {name:10} {end - start:9d}")
        prev = end
    assert prev == END
    before = measure()
    assert before[:2] == (payload + word(psmem + 36), available + word(psmem + 44))
    print("total / free / largest", *before)
    if request:
        if not (512 < request < END - BASE):
            raise ValueError("probe must be a dynamic-pool request")
        address = call(0x10420100, request)
        print(f"malloc({request})", hex(address))
        if address:
            assert (
                word(psmem + 32)
                <= address
                < address + request
                <= word(psmem + 32) + word(psmem + 36)
            )
            # Touch the whole block. Testing only its ends missed the old
            # decoder image buried several MiB into the free heap.
            cpu.mem_write(address, b"\xa5" * request)
            assert (
                cpu.mem_read(FRONT, STAGE_PAGE - FRONT) == memory[FRONT - BASE : STAGE_PAGE - BASE]
            )
            assert (
                cpu.mem_read(back, 320 * 320 * 2)
                == memory[back - BASE : back - BASE + 320 * 320 * 2]
            )
            call(0x104200C8, address)
        assert measure() == before


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path, nargs="+")
    parser.add_argument(
        "--mib", type=int, default=0, help="try a contiguous allocation on the copy"
    )
    args = parser.parse_args()
    for dump in args.ram:
        check(dump, args.mib << 20)
