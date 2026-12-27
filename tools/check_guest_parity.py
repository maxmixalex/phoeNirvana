"""Exercise shared guest edits on expanded CAS and non-CAS images using Unicorn."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as uc
from check_guest_identity import check_identity
from check_guest_keypad import check_keypad
from check_guest_usb import check_usb_host
from guest_memory import FLIP, FRONT, POOL_SITE, RESERVE_SITE, STAGE_PAGE, SURFACE_CODE
from guest_parity import BASE, FIELDS, LOOPS, SITES, install_shared
from unicorn import arm_const as arm


def _touch(cpu: uc.Uc, cx: bool) -> None:
    kpc = 0x900E0000
    cpu.mem_map(kpc, 0x1000)
    reads: list[int] = []

    def sensor(emulator: uc.Uc, pc: int, size: int, data: object) -> None:
        reads.append(pc)
        assert emulator.reg_read(arm.UC_ARM_REG_R0) == (0x113EF1B8 if cx else 0x114589C0)
        assert emulator.reg_read(arm.UC_ARM_REG_R1) == 0
        emulator.reg_write(arm.UC_ARM_REG_R0, 0)
        emulator.reg_write(arm.UC_ARM_REG_PC, emulator.reg_read(arm.UC_ARM_REG_LR))

    port = 0x100030AC
    cpu.hook_add(uc.UC_HOOK_CODE, sensor, begin=port, end=port)
    for direction, pin in ((0x800, 0), (0x800, 0x800), (0, 0x800), (0, 0)):
        reads.clear()
        cpu.mem_write(kpc + 0x30, struct.pack("<3I", direction, 0x800, pin))
        cpu.emu_start(0x1001F4F8, 0x1001F508, count=16)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == 0x1001F508
        assert reads == ([] if pin else [port])


def _note(cpu: uc.Uc, cx: bool) -> None:
    # Replay overlapping sends from test_cm_note_ownership against the
    # linked routines. Only task order is synthetic. Both semaphore
    # operations and the recursive lock use the guest's ARM code.
    lock, owner, current = (
        (0x100FB320, 0x1138AC30, 0x11430858) if cx else (0x100FB54C, 0x113F4430, 0x1149A060)
    )
    unlock = lock + 0xC0
    depth, lst, cnt = owner + 0x54, owner + 4, owner + 0x2C
    gui, power, edit, done = 0x11F10000, 0x11F20000, 0x11F30000, 0x11FFD000

    def put(addr: int, value: int) -> None:
        cpu.mem_write(addr, struct.pack("<I", value))

    def state() -> tuple[int, ...]:
        return tuple(
            struct.unpack("<I", cpu.mem_read(a, 4))[0] for a in (owner, depth, lst + 24, cnt + 24)
        )

    for task in (gui, power, edit):
        put(task + 12, 0x5441534B)
        put(task + 0x24, task + 0x4000)
        put(task + 0x28, task + 0x8000)
        put(task + 0x34, 0x4000)
    put(owner, 0)
    put(depth, 0)
    for sem in (lst, cnt):
        put(sem + 12, 0x53454D41)
        put(sem + 24, 1)
        put(sem + 32, 0)
        put(sem + 36, 0)

    def send(task: int, pc: int, mode: int = 0) -> None:
        put(current, task)
        stack = task + 0x8000 - 8
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, stack)
        cpu.reg_write(arm.UC_ARM_REG_LR, done)
        cpu.reg_write(arm.UC_ARM_REG_R0, mode)
        cpu.emu_start(pc, done, count=1000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == done
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == stack
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == 0

    idle = (0, 0, 1, 1)
    send(gui, lock)
    send(gui, lock)
    send(power, lock)
    send(power, unlock)
    assert state() == (gui, 2, 0, 1)
    send(gui, unlock)
    send(gui, unlock)
    assert state() == idle
    # The non-owner completes after the owner. A release by both senders
    # would leave NOTE_LST with two tokens instead of one.
    for mutation in (False, True):
        send(gui, lock)
        send(power, lock)
        send(gui, unlock)
        assert state() == idle
        if mutation:
            send(edit, lock, 1)
        send(power, unlock)
        if mutation:
            assert state() == (edit, 0, 0, 1)
            send(edit, unlock, 1)
        assert state() == idle


def _raster(cpu: uc.Uc, cx: bool) -> None:
    source, dest, context, stack = 0x11E00000, 0x11E10000, 0x11E20000, 0x11E30000

    def execute(index: int) -> None:
        _, cas, noncas, span, _crc = LOOPS[index]
        start = noncas if cx else cas
        cpu.emu_start(start, start + span, count=128)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == start + span

    guard = b"\x88" * 4
    color = b"\xd2\x4f"
    cpu.mem_write(context + 0x38, color)
    cpu.mem_write(dest, guard + bytes(40) + guard)
    cpu.reg_write(arm.UC_ARM_REG_R0, 19)
    cpu.reg_write(arm.UC_ARM_REG_R2, dest + 6)
    cpu.reg_write(arm.UC_ARM_REG_R4, context)
    execute(0)
    assert cpu.mem_read(dest, 48) == guard + bytes(2) + color * 19 + guard
    cpu.mem_write(source, bytes(range(40)))
    cpu.reg_write(arm.UC_ARM_REG_R0, source)
    cpu.reg_write(arm.UC_ARM_REG_R4, 10)
    cpu.reg_write(arm.UC_ARM_REG_IP, dest + 4)
    execute(1)
    assert cpu.mem_read(dest, 48) == guard + bytes(range(40)) + guard
    # Preserve the forward copy order even when the destination overlaps.
    cpu.reg_write(arm.UC_ARM_REG_R0, dest + 4)
    cpu.reg_write(arm.UC_ARM_REG_R4, 9)
    cpu.reg_write(arm.UC_ARM_REG_IP, dest + 8)
    execute(1)
    assert cpu.mem_read(dest, 48) == guard + bytes(range(4)) * 10 + guard
    clip = struct.pack("<4I", 8, 7, 62, 43)
    cpu.mem_write(context + 12, struct.pack("<I", source))
    cpu.mem_write(source + 12, clip)
    cpu.mem_write(stack + 0x50, struct.pack("<2I", 320, 240))
    cpu.reg_write(arm.UC_ARM_REG_SP, stack)
    cpu.reg_write(arm.UC_ARM_REG_R4, context)
    execute(2)
    assert cpu.mem_read(stack, 20) == struct.pack("<I", 320) + clip
    assert cpu.reg_read(arm.UC_ARM_REG_R3) == 240


def _channels(cpu: uc.Uc, cx: bool) -> None:
    # Execute the classifier at the guest call, stopping at the original log
    # routine or its continuation. Only the queue and call frames are synthetic.
    delta = 0x308 if cx else 0
    # Place the CX queue above the 32 MiB boundary.
    stack, event = 0x11E00000, 0x11E02000
    obj = 0x12010000 if cx else 0x11E01000
    cpu.reg_write(arm.UC_ARM_REG_SP, stack)

    def put(addr: int, value: int) -> None:
        cpu.mem_write(addr, struct.pack("<I", value))

    def run(site: int, end: int) -> None:
        cpu.emu_start(site, end, count=96)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == stack

    sync = 0x100D1DAC + delta
    cpu.reg_write(arm.UC_ARM_REG_R4, event)
    put(obj, 0xF1CB)
    put(obj + 16, event)
    fields = {
        0x1C: obj,
        0x2C: 0x100CE664 + delta,
        0x34: 62000,
        0x48: 62000,
        0x4C: obj,
        0x54: 0x100CC244 + delta,
        0x84: 0x100C9BBC + delta,
    }
    for off, value in fields.items():
        put(stack + off, value)
    # Only an empty queue on the actual idle-timeout path becomes informational.
    for result, pending, wrong, level in (
        (-50, 0, 0, 3),
        (-50, 1, 0, 1),
        (-49, 0, 0, 1),
        *((-50, 0, field, 1) for field in fields),
    ):
        cpu.reg_write(arm.UC_ARM_REG_R7, result & 0xFFFFFFFF)
        put(obj + 4, pending)
        if wrong:
            put(stack + wrong, 0)
        run(sync, sync + 4)
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == level
        if wrong:
            put(stack + wrong, fields[wrong])

    site = 0x100DF178 + delta
    label = 0x10AB4968 if cx else 0x10B1CFA8
    cpu.reg_write(arm.UC_ARM_REG_R4, obj)
    for state, name, level in ((2, label, 3), (3, label, 1), (2, 0, 1)):
        put(stack + 8, name)
        put(obj + 8, state)
        cpu.reg_write(arm.UC_ARM_REG_IP, event)
        cpsr = cpu.reg_read(arm.UC_ARM_REG_CPSR)
        run(site - 4, 0x100CF68C + delta)
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == level
        assert cpu.reg_read(arm.UC_ARM_REG_LR) == site + 4
        assert cpu.reg_read(arm.UC_ARM_REG_IP) == event
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) == cpsr

    # Both guest images use the same selector map. Leave reads and unrelated
    # outputs on the native path. Reject bank 5 mutations before any MMIO.
    slot = 0x10BEFF68 if cx else 0x10C588D8
    dispatch = struct.unpack("<I", cpu.mem_read(slot, 4))[0]
    selectors = cpu.mem_read(slot + 0x24, 34)
    for op in (1002, 1006, 1007):
        for pin in (*range(35), 40):
            reject = op != 1007 and (pin >= 34 or selectors[pin] >= 32)
            cpu.mem_write(obj, struct.pack("<4I", op, 0, 0, pin))
            cpu.reg_write(arm.UC_ARM_REG_R1, obj)
            cpu.reg_write(arm.UC_ARM_REG_LR, event)
            run(dispatch, event if reject else 0x10008098)
            assert cpu.mem_read(obj + 8, 4) == struct.pack("<i", -113 if reject else 0)
    # The two inline read/modify/write blocks have no driver dispatch.
    # They must be skipped with r1 set for the next original class command.
    cradle = 0x1061DED8 if cx else 0x1061F078
    run(cradle, cradle + 0xB4)
    assert cpu.reg_read(arm.UC_ARM_REG_R1) == 0


def _run(image: bytes, cx: bool) -> None:
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x4000000 if cx else 0x2000000)
    cpu.mem_write(BASE, image)
    stack, record, done = 0x11FFF000, 0x11FFE000, 0x11FFD000
    cpu.reg_write(arm.UC_ARM_REG_SP, stack)

    def call(start: int, arg: int) -> int:
        cpu.reg_write(arm.UC_ARM_REG_LR, done)
        cpu.reg_write(arm.UC_ARM_REG_R0, arg)
        cpu.emu_start(start, done, count=256)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == done and cpu.reg_read(arm.UC_ARM_REG_SP) == stack
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    # Observe each free after the field was cleared, then execute the native
    # null path on the second pass without running an uninitialized heap.
    pointers = [record + 0x100 + field for field in FIELDS]
    for field, pointer in zip(FIELDS, pointers, strict=True):
        cpu.mem_write(record + field, struct.pack("<I", pointer))
    cleanup = 0x103634E4 if cx else 0x10364504
    free = 0x104200C8 if cx else 0x104210E8
    freed: list[int] = []

    def free_hook(cpu: uc.Uc, pc: int, size: int, data: object) -> None:
        pointer = cpu.reg_read(arm.UC_ARM_REG_R0)
        if pointer:
            assert not any(cpu.mem_read(record + FIELDS[len(freed)], 4))
            cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))
        freed.append(pointer)

    cpu.hook_add(uc.UC_HOOK_CODE, free_hook, begin=free, end=free)
    assert call(cleanup, record) == 0 and freed == pointers
    assert call(cleanup, record) == 0 and freed == pointers + [0] * len(FIELDS)

    lookup = 0x10420438 if cx else 0x10421458
    allocate = 0x103A4C90 if cx else 0x103A5CB0
    table = struct.unpack("<I", cpu.mem_read(lookup + 0x7C, 4))[0]
    cpu.mem_write(table, struct.pack("<11I", 2, 1, 0, 0, 0, 16, 2, 0, 0, 0, 32))
    tried: list[int] = []

    def pool_hook(cpu: uc.Uc, pc: int, size: int, data: object) -> None:
        tried.append(cpu.reg_read(arm.UC_ARM_REG_R0))
        cpu.mem_write(cpu.reg_read(arm.UC_ARM_REG_R1), struct.pack("<I", record))
        cpu.reg_write(arm.UC_ARM_REG_R0, int(tried[-1] == 1))
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    cpu.hook_add(uc.UC_HOOK_CODE, pool_hook, begin=allocate, end=allocate)
    assert call(lookup, 16) == record and tried == [1, 2]
    tried.clear()
    assert call(lookup, 17) == record and tried == [2]
    tried.clear()
    assert call(lookup, 33) == 0 and not tried

    sent = 0x102F243C if cx else 0x102F2F64
    for operation, offset in ((1, 12), (4, 28), (7, 12)):
        cpu.reg_write(arm.UC_ARM_REG_R5, operation)
        cpu.emu_start(sent - 4, sent + offset, count=4)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == sent + offset
    for site, *_ in SITES:
        assert cpu.mem_read(site + (0x308 if cx else 0), 4) == struct.pack("<I", 0xE3A00003)
    _raster(cpu, cx)
    _channels(cpu, cx)
    _touch(cpu, cx)
    _note(cpu, cx)
    check_usb_host(cpu, cx)


def _surface(image: bytes) -> None:
    # Execute the stage 11 handoff with the ARM926 page-table base and
    # decoder surface. Unicorn silently accepts some later CP15 encodings.
    # The first 4 KiB of this slot are ARM code and its literal pool.
    # DDI0198D tables 2-18/19. Check only the cache and TLB writes used
    # by this routine, ignoring the condition code and source register.
    start = SURFACE_CODE - BASE
    for i in range(start, start + 4096, 4):
        op = struct.unpack_from("<I", image, i)[0] & 0x0FFF0FFF
        if op & 0x0F100F10 == 0x0E000F10:
            assert op in (0x0E070F3E, 0x0E070F3A, 0x0E070F9A, 0x0E080F17), (
                f"unexpected CP15 write at {BASE + i:#x}"
            )

    lcd, decoder = 0xC0000000, 0x12810000
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x4000000)
    cpu.mem_write(BASE, image)
    cpu.reg_write(arm.UC_ARM_REG_SP, 0x11FFF000)
    cpu.mem_map(lcd, 4096)
    cpu.mem_write(lcd + 16, struct.pack("<II", decoder, decoder))
    pixels = bytes(range(256)) * (320 * 240 * 2 // 256)
    cpu.mem_write(decoder, pixels)
    table = int(cpu.cpr_read(15, 0, 2, 0, 0, 0, False))
    cpu.mem_map(table, 16384)
    entry = table + 4 * (FRONT >> 20)
    cpu.mem_write(entry, struct.pack("<I", 0x11400C1E))
    cpu.emu_start(POOL_SITE, POOL_SITE + 4, count=100000)
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == POOL_SITE + 4
    assert cpu.mem_read(entry, 4) == struct.pack("<I", (STAGE_PAGE - 1024) | 0x11)
    assert cpu.mem_read(lcd + 16, 8) == struct.pack("<II", FRONT, FRONT)
    assert cpu.mem_read(FRONT, len(pixels)) == pixels
    # Refuse a missing or partly modified pool mapping. Do not move
    # the fixed pools, stage, or upper guard to get a second scanout.
    first, end, coarse = 0x12140000, 0x13EF0000, 0x1138A000
    cpu.mem_write(table + 4 * (end >> 20), struct.pack("<I", coarse | 0x11))
    for i in range(176, 240):
        page = (0x13E00000 + ((i & ~15) << 12)) | 0xFFD
        cpu.mem_write(coarse + 4 * i, struct.pack("<I", page))
    original = bytes(cpu.mem_read(coarse, 1024))
    for valid in (False, True):
        last = coarse + 4 * 239
        cpu.mem_write(last, original[4 * 239 : 4 * 240] if valid else bytes(4))
        before = bytes(cpu.mem_read(coarse, 1024))
        cpu.reg_write(arm.UC_ARM_REG_R6, end)
        cpu.reg_write(arm.UC_ARM_REG_R7, first)
        cpu.emu_start(RESERVE_SITE, RESERVE_SITE + 4, count=120000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RESERVE_SITE + 4
        limit = end - 320 * 320 * 2 if valid else end
        assert cpu.reg_read(arm.UC_ARM_REG_R12) == limit - first
        assert cpu.mem_read(FLIP, 8) == struct.pack("<II", limit if valid else 0, 0)
        if not valid:
            assert cpu.mem_read(coarse, 1024) == before
        else:
            assert cpu.mem_read(coarse + 190 * 4, 4) == struct.pack("<I", limit | 0xFFA)
            assert cpu.mem_read(last, 4) == struct.pack("<I", (end - 65536) | 0xFF9)


def check(cas: Path, noncas: Path) -> None:
    cm = cas.read_bytes()
    other = noncas.read_bytes()
    with tempfile.TemporaryDirectory() as work:
        for cx, image in enumerate((cm, other)):
            edited = bytearray(image)
            install_shared(edited, bool(cx), Path(work))
            assert image == edited, "expanded runtime is missing shared edits"
            check_identity(image, bool(cx), Path(work))
            _run(image, bool(cx))
    _surface(other)
    check_keypad(cm, other)
    for _, a, b, size, _crc in LOOPS:
        assert cm[a - BASE : a - BASE + size] == other[b - BASE : b - BASE + size]


def unpack(files: Path, path: Path, *, family: int | None = None) -> bytes:
    """Reconstruct the shipped image from the same four streams as the SRAM decoder."""
    from boot_layers import expand
    from boot_package import OS, resolve_runtime

    os_file = (files / "os" / path).read_bytes()
    tag, key, length, *_, identity, _crc = OS.unpack_from(os_file)
    assert tag == b"PNOS0001"
    runtime = files / "runtime"
    host, guest, split = resolve_runtime(
        (runtime / "host.pnrt.tns").read_bytes(),
        (runtime / "guest.pnrt.tns").read_bytes(),
        key,
        identity,
        family,
    )
    assert guest[:4] == b"PNCZ" and 0 < split < len(guest) - 128
    body = bytearray()
    for part in (
        os_file[OS.size : OS.size + length],
        guest[128 : 128 + split],
        host,
        guest[128 + split :],
    ):
        assert expand(part, body) == len(part)
    return bytes(body)


def check_release(files: Path) -> None:
    from cx_guest.check_boot_plate import verify as plate
    from cx_guest.check_prefetch import verify as prefetch

    with tempfile.TemporaryDirectory() as work:
        cas, noncas = Path(work) / "cas", Path(work) / "noncas"
        cas.write_bytes(unpack(files, Path("6.4.0.74-cas.pnos.tns"), family=2))
        noncas.write_bytes(unpack(files, Path("6.4.0.74.pnos.tns"), family=1))
        check(cas, noncas)
        prefetch(noncas)
        for columns in (False, True):
            plate(noncas.read_bytes(), columns)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cas", nargs="?", type=Path)
    parser.add_argument("noncas", nargs="?", type=Path)
    parser.add_argument(
        "--files", type=Path, help="check both packaged guests, display and exception path"
    )
    args = parser.parse_args()
    if args.files and not (args.cas or args.noncas):
        check_release(args.files)
    elif not args.files and args.cas and args.noncas:
        check(args.cas, args.noncas)
    else:
        parser.error("provide --files DIRECTORY or two expanded images")
    print("CAS and non-CAS shared 6.4 guest checks passed")
