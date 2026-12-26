"""Independent offline test of a newly built disk with the project REL driver.

Only the in-memory working copy can be written. This module is not imported
by the factory. All addresses belong to the two offline 6.4.0.74 fixtures.
"""

import hashlib
import io
import struct
from types import SimpleNamespace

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


# Per-entry bindings, CAS and non-CAS respectively. The role names are local
# to this test harness. Code, kernel tables and resource pools move separately.
_ENTRIES = {
    "log": (0x10017DAC, 0x10017DAC),
    "physical_init": (0x1001B91C, 0x1001B91C),
    "physical_read": (0x100754B0, 0x1007586C),
    "fatal": (0x103A3704, 0x103A26E4),
    "sem_post": (0x103A7964, 0x103A6944),
    "sem_create": (0x103A79DC, 0x103A69BC),
    "sem_take": (0x103A7AAC, 0x103A6A8C),
    "sem_delete": (0x103A7B80, 0x103A6B60),
    "preemption": (0x103A84A0, 0x103A7480),
    "pool_free": (0x103A8EEC, 0x103A7ECC),
    "pool_allocate": (0x103A9404, 0x103A83E4),
    "allocate_aux": (0x103A9614, 0x103A85F4),
    "timer": (0x103A9C64, 0x103A8C44),
    "resume": (0x1042A31C, 0x104292FC),
    "control": (0x1042C090, 0x1042B070),
    "protect": (0x1042C188, 0x1042B168),
    "unprotect": (0x1042C1F0, 0x1042B1D0),
    "contention": (0x1042C340, 0x1042B320),
    "close": (0x10491CA8, 0x10490C88),
    "open": (0x10492C18, 0x10491BF8),
    "read": (0x10493DF0, 0x10492DD0),
    "write": (0x10494B54, 0x10493B34),
    "nu_done": (0x10496850, 0x10495830),
    "nu_next": (0x104968BC, 0x1049589C),
    "nu_first": (0x1049691C, 0x104958FC),
    "volume_select": (0x10496BE8, 0x10495BC8),
    "task_array": (0x10499518, 0x104984F8),
    "register_task": (0x1049983C, 0x1049881C),
    "vfs_init": (0x10499C18, 0x10498BF8),
    "unmount": (0x10499C94, 0x10498C74),
    "mount": (0x1049A088, 0x10499068),
    "fx_slot0": (0x104A9714, 0x104A86F4),
    "fx_slot1": (0x104A97BC, 0x104A879C),
    "fx_slot2": (0x104A9898, 0x104A8878),
    "fx_slot3": (0x104A9994, 0x104A8974),
    "fx_slot4": (0x104A9B74, 0x104A8B54),
    "discard": (0x104AA35C, 0x104A933C),
    "page_read": (0x104AB130, 0x104AA110),
    "page_write": (0x104AB1B8, 0x104AA198),
    "geometry": (0x104B7614, 0x104B65F4),
    "trace": (0x104B8990, 0x104B7970),
    "alloc": (0x104B9C0C, 0x104B8BEC),
    "free": (0x104B9C78, 0x104B8C58),
    "first_result": (0x104CC614, 0x104CB5F4),
    "next_result": (0x104CC858, 0x104CB838),
    "rel_register": (0x104CD500, 0x104CC4E0),
    "console": (0x10A4CE24, 0x109E5080),
    "post_proxy": (0x10A4D5AC, 0x109E5808),
    "wait_proxy": (0x10A4D5D4, 0x109E5830),
    "delete_proxy": (0x10A4D638, 0x109E5894),
    "create_proxy": (0x10A4D660, 0x109E58BC),
    "arena": (0x11330390, 0x112C72A0),
    "pool0": (0x113E6744, 0x1137CF44),
    "gate1": (0x1148696C, 0x1141D164),
    "gate2": (0x1148697C, 0x1141D174),
    "gate3": (0x11486A3C, 0x1141D234),
    "current": (0x1149A060, 0x11430858),
    "execute": (0x1149A068, 0x11430860),
    "task_lock": (0x1149A070, 0x11430868),
    "system_lock": (0x1149A558, 0x11430D50),
    "file_count": (0x114C45C4, 0x1145ADBC),
    "file_slots": (0x114C46CC, 0x1145AEC4),
    "desc_slots": (0x114CB29C, 0x11461A94),
    "descriptor": (0x114CB478, 0x11461C70),
    "registry": (0x114CBB58, 0x11462350),
    "workspace": (0x114CC284, 0x11462A7C),
    "driver": (0x114CE738, 0x11464F30),
}


def _fixture(raw):
    # Only the original OS payload is mapped for the non-CAS capture.
    # The remaining RAM belongs to the emulator, not the fixture.
    if len(raw) == 0x1538000:
        digest = "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"
        edition = 0
    elif len(raw) in (0x136074C, 64 << 20):
        raw = raw[:0x136074C]
        digest = "94a66d6c847e55aa498602a7fe060f9822986f51af71aa4170b8f9e5b0ea4c52"
        edition = 1
    else:
        raise ValueError("expected a 6.4.0.74 filesystem fixture")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("unknown 6.4.0.74 filesystem fixture")
    return raw, SimpleNamespace(**{name: pair[edition] for name, pair in _ENTRIES.items()})


def mount(db, raw, adapter, callback):
    if not __debug__:
        raise ValueError("use normal Python for the offline factory")
    raw, api = _fixture(raw)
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
        api.resume: "task resume requires scheduler",
        api.timer: "system timer handler requires scheduler/clock",
        api.fatal: "RTOS fatal/system-error entry",
        api.contention: "contention/scheduling path",
        api.control: "scheduler wake path",
    }

    def hook(uc, pc, n, d):
        nonlocal active_lock
        if pc in unsupported:
            raise RuntimeError(f"{pc:#x}: {unsupported[pc]}")
        if pc in (api.physical_init, api.physical_read):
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
        if pc in (api.pool_allocate, api.allocate_aux):
            pool, out, size, suspend = [uc.reg_read(r) for r in REGS]
            if pc == api.pool_allocate:
                assert pool in pools and suspend == 0 and size
            assert 0x30000000 <= out <= 0x303FFFFC and out % 4 == 0
            a = allocate(size)
            put(out, a)
            if pc == api.pool_allocate:
                pool_allocations[a] = size
            return ret()
        if pc == api.pool_free:
            a = uc.reg_read(REGS[0])
            size = pool_allocations.pop(a)
            uc.mem_write(a, b"\xdd" * size)
            return ret()
        if pc == api.alloc:
            return ret(allocate(uc.reg_read(REGS[0])))
        # General allocations are discarded on teardown. Suppress console output.
        if pc in (api.console, api.log, api.free, api.trace):
            return ret()
        if pc == api.protect:
            a = uc.reg_read(REGS[0])
            assert (
                a in (api.system_lock, api.task_lock, api.gate1, api.gate3, api.gate2)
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
        if pc == api.unprotect:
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
        if pc == api.preemption:
            new = uc.reg_read(REGS[0])
            assert new in (8, 10)
            old = 10 if bytes(uc.mem_read(task + 0x1B, 1))[0] else 8
            uc.mem_write(task + 0x1B, bytes([int(new == 10)]))
            ret(old)
            return None
        if pc in (
            api.create_proxy,
            api.delete_proxy,
            api.wait_proxy,
            api.post_proxy,
            api.sem_create,
            api.sem_delete,
            api.sem_take,
            api.sem_post,
        ):
            a = uc.reg_read(UC_ARM_REG_R0)
            if pc in (api.create_proxy, api.sem_create):
                assert a not in semaphores
                semaphores[a] = uc.reg_read(UC_ARM_REG_R2)
            elif pc in (api.delete_proxy, api.sem_delete):
                assert a in semaphores
                del semaphores[a]
            elif pc in (api.wait_proxy, api.sem_take):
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
        (api.page_read, "plb_read"),
        (api.page_write, "plb_write"),
        (api.discard, "plb_discard"),
    ]:
        original = raw[a - 0x10000000 : a - 0x10000000 + 8]
        assert bytes(u.mem_read(a, 8)) == original
        replacement = bytes.fromhex("04f01fe5") + struct.pack("<I", sym[name])
        u.mem_write(a, replacement)

    for pc in [
        *unsupported,
        api.pool_allocate,
        api.pool_free,
        api.protect,
        api.unprotect,
        api.preemption,
        api.allocate_aux,
        api.console,
        api.log,
        api.sem_create,
        api.sem_delete,
        api.sem_take,
        api.sem_post,
        0x20000000,
        api.physical_init,
        api.physical_read,
        api.alloc,
        api.free,
        api.trace,
        api.create_proxy,
        api.delete_proxy,
        api.wait_proxy,
        api.post_proxy,
    ]:
        u.hook_add(UC_HOOK_CODE, hook, begin=pc, end=pc)

    # Native NU_Get_First/Next report -3024 both on I/O failure and end.
    # Observe the lower REL result at the two original return addresses.
    lower = []

    def observe(uc, pc, _size, _data):
        lower.append((pc, uc.reg_read(UC_ARM_REG_R0)))

    for site in (api.first_result, api.next_result):
        u.hook_add(UC_HOOK_CODE, observe, begin=site, end=site)
    directory = {"nu_first": api.first_result, "nu_next": api.next_result}
    services = {
        key: getattr(api, key)
        for key in ("open", "close", "read", "write", "nu_first", "nu_next", "nu_done")
    }

    def call(name, *args):
        pc = services[name] if name in services else sym[name] if isinstance(name, str) else name
        lower.clear()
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
        result = u.reg_read(REGS[0])
        if name in directory:
            expected = {0: 0, 2**32 - 3024: 18}
            if result not in expected or lower != [(directory[name], expected[result])]:
                raise ValueError(f"directory read failed: {result:#x}, REL {lower}")
        return result

    def ok(name, *args, nonzero=False):
        result = call(name, *args)
        if bool(result) != nonzero:
            raise RuntimeError(f"unexpected return from {name}: {result:#x}")

    disk, diskobj = 0x30006000, 0x30006100
    driver, private, descriptor = 0x30007000, 0x30007100, api.descriptor
    put(disk, diskobj)
    put(driver + 8, diskobj)
    put(api.driver, driver)
    put(private, 0)
    put(diskobj + 0x28, 2048)
    ok(api.geometry, diskobj + 0x34, db.sectors, nonzero=True)
    ok("plb_init", 0x20000000, driver + 8, db.sectors, 0x30000000, 0x30400000)
    u.mem_write(
        descriptor,
        struct.pack(
            "<11I",
            api.fx_slot0,
            api.fx_slot1,
            api.fx_slot2,
            api.fx_slot3,
            api.fx_slot4,
            0,
            1,
            0,
            0,
            0,
            0,
        ),
    )
    u.mem_write(descriptor + 0x24, b"fx0\0fx\0")
    registry = struct.pack("<7I", 1, 0, 0, 0, private, descriptor, 0) + b"fx0\0" + b"\0" * 4
    u.mem_write(api.registry, registry)
    # Explicit host-only single-task fixture; fields below are tied to saved
    # original instructions, not treated as recovered production RTOS state.
    for a in (api.arena, api.workspace, api.pool0, api.pool0 + 4):
        put(a, 0x3000C000)
    put(api.pool0 + 8 + 0x24 * 4, 0x3000C100)
    put(api.pool0 + 8 + 0x23 * 4, 0x3000C200)
    put(api.pool0 + 8 + 0x25 * 4, 0x3000C300)
    u.mem_write(task - 4, b"\0" * 0x104)
    put(task - 4, 1)
    put(task + 0xC, 0x5441534B)
    u.mem_write(task + 0x10, b"ZIPTEST\0")
    put(task + 0x24, 0x30300000)
    put(task + 0x28, 0x30400000)
    put(task + 0x30, 0x100000)
    put(task + 0x34, 0x100000)
    put(api.current, task)
    put(api.execute, task)
    put(api.file_count + 4, 1)
    # Original descriptor allocator searches exactly 50 entries for -1.
    u.mem_write(api.desc_slots, b"\xff" * 200)
    for i in range(50):
        put(api.file_slots + i * 0x228, 0xFFFFFFFF)
    ok(
        api.vfs_init, 0x3000C000
    )  # original VFS init: semaphores, descriptor state, task array, event group
    # Original init clears device slots. Reapply only previously bound virtual FX device.
    u.mem_write(api.registry, registry)
    # Original REL registration runs REL initialization and saves exact callbacks.
    relname = 0x30007A00
    u.mem_write(relname, b"REL\0")
    ok(api.rel_register, relname)
    # No hand-written A mount entry: original generic mount invokes original REL.
    drv, devname = 0x30007A20, 0x30007A40
    u.mem_write(drv, b"A\0")
    u.mem_write(devname, b"fx0\0")
    ok(api.mount, relname, drv, devname, 0)
    ok(api.task_array)  # original allocation+zero of VFS taskarray
    ok(api.register_task)  # original current-task registration
    ok(api.volume_select, 0)  # original current-volume selection A
    result = callback(u, call)
    u.mem_write(0x30007A00, b"A\0")
    ok(api.unmount, 0x30007A00)
    ok("plb_sync")
    return result
