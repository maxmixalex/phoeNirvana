"""Run the private 4.5 ARM cache with the W42 post-mount allocation sizes."""

import struct
import sys
from pathlib import Path

import unicorn as un
from elftools.elf.elffile import ELFFile
from resident_pages import private_pages
from unicorn import arm_const as arm
from vbf_regions import CX_CREATE, REGION_SLOTS, install_regions

INVALIDATE, DESTROY, GET, PUT, FILL = 0x1044CE44, 0x1044CF24, 0x1044D05C, 0x1044D178, 0x1044DE74
RESET, ALLOC, CONSISTENT, STATS = 0x13100E58, 0x13101068, 0x13100DB4, 0x13002DB0
STACK, STOP = 0x13100000, 0x11223344
PACKED, TABLE = 0x11540000, 0x116B0000


def exercise(inputs: Path, slots: int) -> int:
    image = bytearray((inputs / "noncas/resident.bin").read_bytes())
    if slots != 3:
        full = bytearray(PACKED - 0x10000000) + image
        install_regions(full, private_pages(full, True), True)
        image = full[PACKED - 0x10000000 :]
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    for region, descriptor in enumerate(struct.unpack_from("<4096I", image, TABLE - PACKED)):
        if descriptor & 3 != 1:
            continue
        entries = struct.unpack_from("<256I", image, (descriptor & -1024) - PACKED)
        for page, entry in enumerate(entries):
            if PACKED <= entry < TABLE:
                va = (region << 20) | (page << 12)
                offset = (entry & -4096) - PACKED
                cpu.mem_map(va, 4096)
                cpu.mem_write(va, bytes(image[offset : offset + 4096]))
    with (inputs / "gate/disk.elf").open("rb") as stream:
        for seg in ELFFile(stream).iter_segments():
            if seg["p_type"] == "PT_LOAD":
                cpu.mem_map(seg["p_vaddr"], 0x4000)
                cpu.mem_write(seg["p_vaddr"], seg.data())

    def call(fn: int, *args: int) -> int:
        for i, arg in enumerate(args):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, arg)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.emu_start(fn, STOP, count=3000000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP and cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    def stats() -> tuple[int, int]:
        fields = struct.unpack("<20I", cpu.mem_read(STATS, 80))
        assert not fields[3] and not fields[12] and call(CONSISTENT)
        return fields[13], fields[17]

    # Reproduce the allocation order of the mounted W42 model. Only the
    # VBF constructor and its own locks execute here; other objects occupy
    # the same heap space as in the captured allocator, without flash I/O.
    assert call(RESET) == 0
    for size in (80, 64, 64, 2112, 2112, 80, 96, 2048, 96, 2048, 64, 48):
        assert call(ALLOC, size)
    vbf = call(ALLOC, 0xA4C)
    assert vbf
    cpu.mem_write(vbf + 0x218, struct.pack("<H", 61))
    for size in (8192, 64, 48):
        assert call(ALLOC, size)
    cache = call(CX_CREATE, vbf)
    assert cache
    cpu.mem_write(vbf + 0xA20, struct.pack("<I", cache))
    for size in (16, 26160, 64, 64, 64, 262144, 560, 64, 160, 65552, 32, 1024, 48, 16):
        assert call(ALLOC, size)
    used = stats()
    assert used == (402224 + (slots - 3) * (0x2170 + 64), slots + 2)
    fills = []

    def fill(m: un.Uc, pc: int, size: int, user: object) -> None:
        assert m.reg_read(arm.UC_ARM_REG_R0) == vbf
        entry = m.reg_read(arm.UC_ARM_REG_R1)
        slot, offset = divmod(entry - cache - 0x18C, 0x2170)
        assert not offset and 0 <= slot < slots
        fills.append(slot)
        m.mem_write(entry, b"\1\0")
        m.reg_write(arm.UC_ARM_REG_PC, m.reg_read(arm.UC_ARM_REG_LR))

    # Replace only the NAND map fill. Token accounting, selection, reuse,
    # eviction, release, invalidate, re-create and destroy run native ARM.
    cpu.hook_add(un.UC_HOOK_CODE, fill, begin=FILL, end=FILL)
    call(INVALIDATE, vbf)
    held = [call(GET, vbf, i) for i in range(slots)]
    assert sorted(fills) == list(range(slots))
    for i, entry in enumerate(held):
        assert call(GET, vbf, i) == entry
        call(PUT, entry)
    assert len(fills) == slots
    call(PUT, held[-1])
    assert call(GET, vbf, slots) == held[-1]
    for entry in held:
        call(PUT, entry)
    assert len(fills) == slots + 1
    call(INVALIDATE, vbf)
    fills.clear()
    for _ in range(3):
        for i in range(REGION_SLOTS):
            entry = call(GET, vbf, i)
            assert entry
            call(PUT, entry)
    assert call(CX_CREATE, vbf) == cache and stats() == used
    call(DESTROY, vbf)
    assert stats() == (375824, 0)
    print(f"CX {slots} maps, {used[0]} heap bytes, {len(fills)} synthetic fills")
    return len(fills)


if __name__ == "__main__":
    kit = Path(sys.argv[1])
    assert exercise(kit, 3) == 3 * REGION_SLOTS
    assert exercise(kit, REGION_SLOTS) == REGION_SLOTS
