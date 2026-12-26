"""Independent offline test of a newly built disk with the project REL driver.

Only the in-memory working copy can be written. This module is not imported
by the factory. The addresses belong exclusively to the existing 6.4 fixture.
"""

import hashlib
import io
import struct

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
SAVED = [
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
]
SP = 0x303FFF00
STOP = 0x21000000


def mount(db, raw, adapter, callback):
    if not __debug__:
        raise ValueError("use normal Python for the offline factory")
    if (
        hashlib.sha256(raw).hexdigest()
        != "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"
    ):
        raise ValueError("expected the existing 6.4 filesystem fixture")
    e = ELFFile(io.BytesIO(adapter))
    sym = {s.name: s["st_value"] for s in e.get_section_by_name(".symtab").iter_symbols()}
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_926)
    u.ctl_set_tcg_buffer_size(16 * 1024 * 1024)
    u.mem_map(0x10000000, 0x1600000)
    u.mem_write(0x10010000, raw[0x10000:])

    for seg in e.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
            u.mem_write(seg["p_vaddr"], seg.data())
    for a, n in [(0x20000000, 0x1000), (STOP, 0x1000), (0x30000000, 0x400000)]:
        u.mem_map(a, n)
    u.mem_write(0x20000000, bytes.fromhex("1eff2fe1"))
    heap = 0x30010000

    def allocate(n):
        nonlocal heap
        addr = heap
        heap += (n + 7) & ~7
        # The volume reader reserves the 32 KiB transfer buffer at 0x30200000.
        if n > 0x100000 or heap > 0x30200000:
            raise MemoryError("REL heap exhausted")
        u.mem_write(addr, b"\xcd" * n)
        return addr

    semaphores = {}

    def word(a):
        return struct.unpack("<I", u.mem_read(a, 4))[0]

    def put(a, v):
        u.mem_write(a, struct.pack("<I", v))

    def ret(v=0):

        u.reg_write(UC_ARM_REG_R0, v & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    task = 0x3000D004
    pools = {
        0x3000C000: "general",
        0x3000C100: "ZIPFS",
        0x3000C200: "file-backed-device",
        0x3000C300: "LOGFS",
    }
    pool_allocations = {}
    active_lock = None
    unsupported = {
        0x1042A31C: "task resume requires scheduler",
        0x103A9C64: "system timer handler requires scheduler/clock",
        0x103A3704: "RTOS fatal/system-error entry",
        0x1042C340: "contention/scheduling path",
        0x1042C090: "scheduler wake path",
    }

    def hook(uc, pc, n, d):
        nonlocal active_lock
        if pc in unsupported:
            raise RuntimeError(f"{pc:#x}: {unsupported[pc]}")
        if pc in (0x1001B91C, 0x100754B0):
            raise RuntimeError("unexpected physical storage access " + hex(pc))
        if pc == 0x20000000:
            op, lba, count, buf = [uc.reg_read(r) for r in REGS]
            if op == 1:
                uc.mem_write(buf, db.read(lba, count))
            elif op == 2:
                db.write(lba, bytes(uc.mem_read(buf, count * 2048)))
            elif op == 3:
                assert lba == count == buf == 0
            elif op == 4:
                assert buf == 0
                db.discard(lba, count)
            else:
                raise RuntimeError("unknown logical transport opcode")
            return ret()
        if pc in (0x103A9404, 0x103A9614):
            pool, out, size, suspend = [uc.reg_read(r) for r in REGS]
            if pc == 0x103A9404:
                assert pool in pools and suspend == 0 and size
            assert 0x30000000 <= out <= 0x303FFFFC and out % 4 == 0
            a = allocate(size)
            put(out, a)
            if pc == 0x103A9404:
                pool_allocations[a] = size
            return ret()
        if pc == 0x103A8EEC:
            a = uc.reg_read(REGS[0])
            size = pool_allocations.pop(a)
            uc.mem_write(a, b"\xdd" * size)
            return ret()
        if pc == 0x104B9C0C:
            return ret(allocate(uc.reg_read(REGS[0])))
        # General allocations are discarded on teardown. Suppress console output.
        if pc in (0x10A4CE24, 0x10017DAC, 0x104B9C78, 0x104B8990):
            return ret()
        if pc == 0x1042C188:
            a = uc.reg_read(REGS[0])
            assert (
                a in (0x1149A558, 0x1149A070, 0x1148696C, 0x11486A3C, 0x1148697C)
                and active_lock is None
                and word(a) == 0
                and word(task + 0x38) == 0
            )
            put(a, task)
            put(a + 4, 0)
            put(task + 0x38, a)
            active_lock = a
            ret(a)
            return None
        if pc == 0x1042C1F0:
            assert (
                active_lock is not None
                and word(task + 0x38) == active_lock
                and word(active_lock) == task
                and word(active_lock + 4) == 0
            )
            put(active_lock, 0)
            put(task + 0x38, 0)
            active_lock = None
            ret(uc.reg_read(REGS[0]))
            return None
        if pc == 0x103A84A0:
            new = uc.reg_read(REGS[0])
            assert new in (8, 10)
            old = 10 if bytes(uc.mem_read(task + 0x1B, 1))[0] else 8
            uc.mem_write(task + 0x1B, bytes([int(new == 10)]))
            ret(old)
            return None
        if pc in (
            0x10A4D660,
            0x10A4D638,
            0x10A4D5D4,
            0x10A4D5AC,
            0x103A79DC,
            0x103A7B80,
            0x103A7AAC,
            0x103A7964,
        ):
            a = uc.reg_read(UC_ARM_REG_R0)
            if pc in (0x10A4D660, 0x103A79DC):
                assert a not in semaphores
                semaphores[a] = uc.reg_read(UC_ARM_REG_R2)
            elif pc in (0x10A4D638, 0x103A7B80):
                assert a in semaphores
                del semaphores[a]
            elif pc in (0x10A4D5D4, 0x103A7AAC):
                assert semaphores.get(a, 0) > 0
                semaphores[a] -= 1
            else:
                assert a in semaphores
                semaphores[a] += 1
            ret()
            return None
        raise RuntimeError(f"unknown service at {pc:#x}")

    # Original ARM branches now enter the compiled C adapter directly. The
    # patch affects only this process's emulated RAM and never emits a raw image.
    for a, name in [
        (0x104AB130, "plb_read"),
        (0x104AB1B8, "plb_write"),
        (0x104AA35C, "plb_discard"),
    ]:
        original = raw[a - 0x10000000 : a - 0x10000000 + 8]
        assert bytes(u.mem_read(a, 8)) == original
        replacement = bytes.fromhex("04f01fe5") + struct.pack("<I", sym[name])
        u.mem_write(a, replacement)

    for pc in [
        *unsupported,
        0x103A9404,
        0x103A8EEC,
        0x1042C188,
        0x1042C1F0,
        0x103A84A0,
        0x103A9614,
        0x10A4CE24,
        0x10017DAC,
        0x103A79DC,
        0x103A7B80,
        0x103A7AAC,
        0x103A7964,
        0x20000000,
        0x1001B91C,
        0x100754B0,
        0x104B9C0C,
        0x104B9C78,
        0x104B8990,
        0x10A4D660,
        0x10A4D638,
        0x10A4D5D4,
        0x10A4D5AC,
    ]:
        u.hook_add(UC_HOOK_CODE, hook, begin=pc, end=pc)

    def call(name, *args):
        pc = sym[name] if isinstance(name, str) else name
        u.reg_write(UC_ARM_REG_CPSR, 0x10)
        u.reg_write(UC_ARM_REG_SP, SP)
        u.reg_write(UC_ARM_REG_LR, STOP)
        for reg, v in zip(SAVED, range(0xABB00000, 0xABB00008), strict=True):
            u.reg_write(reg, v)
        for i, v in enumerate(args):
            if i < 4:
                u.reg_write(REGS[i], v)
            else:
                put(SP + (i - 4) * 4, v)
        u.emu_start(pc, STOP, count=300000000, timeout=20000000)
        if (
            u.reg_read(UC_ARM_REG_PC) != STOP
            or u.reg_read(UC_ARM_REG_SP) != SP
            or [u.reg_read(r) for r in SAVED] != list(range(0xABB00000, 0xABB00008))
        ):
            raise RuntimeError(f"ARM call {pc:#x} did not return normally")
        return u.reg_read(REGS[0])

    def ok(name, *args, nonzero=False):
        result = call(name, *args)
        if bool(result) != nonzero:
            raise RuntimeError(f"unexpected return from {name}: {result:#x}")

    disk, diskobj = 0x30006000, 0x30006100
    driver, private, descriptor = 0x30007000, 0x30007100, 0x114CB478
    put(disk, diskobj)
    put(driver + 8, diskobj)
    put(0x114CE738, driver)
    put(private, 0)
    put(diskobj + 0x28, 2048)
    ok(0x104B7614, diskobj + 0x34, db.sectors, nonzero=True)
    ok("plb_init", 0x20000000, driver + 8, db.sectors, 0x30000000, 0x30400000)
    u.mem_write(
        descriptor,
        struct.pack(
            "<11I", 0x104A9714, 0x104A97BC, 0x104A9898, 0x104A9994, 0x104A9B74, 0, 1, 0, 0, 0, 0
        ),
    )
    u.mem_write(descriptor + 0x24, b"fx0\0fx\0")
    registry = struct.pack("<7I", 1, 0, 0, 0, private, descriptor, 0) + b"fx0\0" + b"\0" * 4
    u.mem_write(0x114CBB58, registry)
    # Explicit host-only single-task fixture; fields below are tied to saved
    # original instructions, not treated as recovered production RTOS state.
    for a in (0x11330390, 0x114CC284, 0x113E6744, 0x113E6748):
        put(a, 0x3000C000)
    put(0x113E6744 + 8 + 0x24 * 4, 0x3000C100)
    put(0x113E6744 + 8 + 0x23 * 4, 0x3000C200)
    put(0x113E6744 + 8 + 0x25 * 4, 0x3000C300)
    u.mem_write(task - 4, b"\0" * 0x104)
    put(task - 4, 1)
    put(task + 0xC, 0x5441534B)
    u.mem_write(task + 0x10, b"ZIPTEST\0")
    put(task + 0x24, 0x30300000)
    put(task + 0x28, 0x30400000)
    put(task + 0x30, 0x100000)
    put(task + 0x34, 0x100000)
    put(0x1149A060, task)
    put(0x1149A068, task)
    put(0x114C45C4 + 4, 1)
    # Original descriptor allocator searches exactly 50 entries for -1.
    u.mem_write(0x114CB29C, b"\xff" * 200)
    for i in range(50):
        put(0x114C46CC + i * 0x228, 0xFFFFFFFF)
    ok(
        0x10499C18, 0x3000C000
    )  # original VFS init: semaphores, descriptor state, task array, event group
    # Original init clears device slots. Reapply only previously bound virtual FX device.
    u.mem_write(0x114CBB58, registry)
    # Original REL registration runs REL initialization and saves exact callbacks.
    relname = 0x30007A00
    u.mem_write(relname, b"REL\0")
    ok(0x104CD500, relname)
    # No hand-written A mount entry: original generic mount invokes original REL.
    drv, devname = 0x30007A20, 0x30007A40
    u.mem_write(drv, b"A\0")
    u.mem_write(devname, b"fx0\0")
    ok(0x1049A088, relname, drv, devname, 0)
    ok(0x10499518)  # original allocation+zero of VFS taskarray
    ok(0x1049983C)  # original current-task registration
    ok(0x10496BE8, 0)  # original current-volume selection A
    result = callback(u, call)
    u.mem_write(0x30007A00, b"A\0")
    ok(0x10499C94, 0x30007A00)
    ok("plb_sync")
    return result
