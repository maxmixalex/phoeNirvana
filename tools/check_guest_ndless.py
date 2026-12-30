"""Run r2023's original SDK selection and first-generation CX LCD detection.

The input stays unchanged. Each run gets a disposable ARM address space.
Stop before the upstream unsupported-version reboot or after selecting the
table. This tests the SDK ABI and the project gate, not full app activation.
"""

import argparse
import hashlib
import struct
from pathlib import Path

import unicorn as uc
from boot_layers import recover
from boot_package import ENTRY, OS, PROFILE, guest_directory, unpack
from guest_ndless import R2023, UNAVAILABLE, phase_offset, profile_label, sdk_slot
from unicorn import arm_const as arm

# Pin this ABI test to the reference binary, independently from any private kit.
RESOURCE = 0x11500298
DIGEST = bytes.fromhex("31fe073d9af63dd25006d0e638b5160c6099d2895bff1fc03b8c10b175733919")
BASE = 0x10000000
STACK, SCRATCH, STOP = 0x11F00000, 0x11E00000, 0x11FF0000
# Offsets in the exact r2023 resource. utils.c writes the selected index
# and syscall row, or calls ut_calc_reboot() for an unknown native entry.
NO_ROW, ROW_READY = RESOURCE + 0x1488, RESOURCE + 0x1584
# Ndless SDK syscall-list.h. These four slots point at writable runtime
# objects, not the code/data in the original pre-initialization OS image.
RUNTIME_DATA = {71, 72, 73, 298}


def word(cpu: uc.Uc, at: int) -> int:
    return int.from_bytes(cpu.mem_read(at, 4), "little")


def fixture(image: bytes) -> uc.Uc:
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 32 << 20)
    cpu.mem_write(BASE, image)
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
    cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
    cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
    return cpu


def bind_columns(cpu: uc.Uc, resource: bytes, cas: bool) -> bytes:
    """Call the shipped CX display provider before r2023 relocates its own tables."""
    from cx_guest.display import NDLESS_PROBE
    from guest_memory import FRONT

    lcd = 0xC0000000
    front = FRONT + (0x300000 if cas else 0)
    task = word(cpu, BASE + 0x6D08)
    cpu.mem_write(task, struct.pack("<5I", task + 4, 0, SCRATCH, 0, 320 * 240 * 2))
    cpu.mem_map(lcd, 4096)
    cpu.mem_write(lcd, struct.pack("<7I", 19 << 2, 319, 239 << 16, 0, front, front, 0x92D))
    cpu.mem_map(0x900A0000, 4096)
    cpu.mem_write(0x900A0000, struct.pack("<I", 0x101))
    cpu.mem_write(RESOURCE, resource)
    cpu.emu_start(word(cpu, NDLESS_PROBE), STOP, count=30000)
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP and cpu.reg_read(arm.UC_ARM_REG_R0) == 1
    cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
    return bytes(cpu.mem_read(RESOURCE, len(resource)))


def check_orientation(cpu: uc.Uc, index: int) -> None:
    """Let upstream's own LCD initializer read its chosen OS table row."""
    from cx_guest.display import DISPLAY, LIMIT

    cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
    cpu.emu_start(RESOURCE + 0xEEC, STOP, count=30000)
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
    assert cpu.mem_read(word(cpu, RESOURCE + 0xFA8), 1) == b"\x01"
    spi = word(cpu, RESOURCE + 0xFA4) + index * 4
    assert DISPLAY <= word(cpu, spi) < LIMIT


def select(cpu: uc.Uc, resource: bytes, index: int | None) -> tuple[int, ...]:
    # Use the ordinary "L" interface. The resource relocates its own Zehn image.
    cpu.mem_write(RESOURCE, resource)
    cpu.mem_write(SCRATCH, struct.pack("<II", SCRATCH + 8, 0) + b"L\0")
    cpu.reg_write(arm.UC_ARM_REG_R0, 1)
    cpu.reg_write(arm.UC_ARM_REG_R1, SCRATCH)

    def stop(m: uc.Uc, pc: int, size: int, data: object) -> None:
        m.emu_stop()

    cpu.hook_add(uc.UC_HOOK_CODE, stop, begin=NO_ROW, end=NO_ROW)
    cpu.emu_start(RESOURCE + 4, ROW_READY, count=500000)
    pc = cpu.reg_read(arm.UC_ARM_REG_PC)
    if index is None:
        assert pc == NO_ROW
        return ()
    assert pc == ROW_READY and word(cpu, word(cpu, RESOURCE + 0x191C)) == index
    ptr = word(cpu, word(cpu, RESOURCE + 0x1928))
    stride = word(cpu, RESOURCE + 0x1920)
    assert stride == 377 * 4 and RESOURCE <= ptr <= RESOURCE + len(resource) - stride
    return struct.unpack("<377I", cpu.mem_read(ptr, stride))


def exercise(cpu: uc.Uc, table: tuple[int, ...], original: bytes) -> int:
    checked = 0
    for slot, target in enumerate(table):
        if not target:
            continue
        at = (target & ~1) - BASE
        if slot in RUNTIME_DATA:
            assert 0 <= at < 32 << 20
            continue
        assert 0 <= at <= len(original) - 8
        assert cpu.mem_read(BASE + at, 8) == original[at : at + 8], slot
        checked += 1
    # e_memcpy and e_memcmp are side-effect-free outside these buffers.
    payload = bytes(range(67))
    src, dst = SCRATCH + 512, SCRATCH + 128
    cpu.mem_write(src, payload)
    for slot, result in ((8, dst), (9, 0)):
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        for i, value in enumerate((dst, src, len(payload))):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, value)
        cpu.emu_start(table[slot], STOP, count=20000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert (
            cpu.reg_read(arm.UC_ARM_REG_R0) == result and cpu.mem_read(dst, len(payload)) == payload
        )
    return checked


def check_gate(image: bytes, cx: bool, disabled: bool) -> None:
    """Single-step the compiled ndless_sync check in phoeNirvana's Nest."""
    phase = phase_offset(image, cx)
    cpu = fixture(image)
    assert word(cpu, BASE + phase) == (UNAVAILABLE if disabled else 0)
    # Branch from the inbound check to the ordinary Nest job, skipping
    # the optional source read whenever pnnd_boot_phase is nonzero.
    pc, skip = (0x116DA952, 0x116DA9BA) if cx else (0x11702FD8, 0x1170303E)
    cpu.emu_start(pc | 1, STOP, count=4)
    assert cpu.reg_read(arm.UC_ARM_REG_R5) == BASE + phase
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == (skip if disabled else pc + 8)
    # First UI must not retry an unavailable or unselected resource.
    cpu.emu_start(0x116DBC0C if cx else 0x117042A0, STOP, count=100)
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP and cpu.reg_read(arm.UC_ARM_REG_R0) == 0
    assert word(cpu, BASE + phase) == (UNAVAILABLE if disabled else 0)


def check(build: Path, resource: Path) -> None:
    content = resource.read_bytes()
    if len(content) != 206320 or hashlib.sha256(content).digest() != DIGEST:
        raise ValueError("expected unmodified upstream r2023 ndless_resources.tns")
    # Version-word fixtures only, including CX II-T. No 5.x boot is implied.
    for first, words in R2023.values():
        for i, entry in enumerate(words):
            stub = bytes(32) + struct.pack("<I", entry)
            assert all(select(fixture(stub), content, first + i)[:10])
    print("r2023: 12 stock entry fixtures selected SDK rows")
    files = build / "files"
    catalog = (files / "runtime/guest.pnrt.tns").read_bytes()
    size, _ = guest_directory(catalog)
    labels = {}
    for key, pos, _, _ in ENTRY.iter_unpack(catalog[8 : size - 8]):
        if not key:
            continue
        family, identity, label = PROFILE.unpack_from(catalog, pos - PROFILE.size)
        labels[key, identity, family] = label
    assert labels
    for path in sorted((files / "os").glob("*.pnos.tns")):
        data = path.read_bytes()
        _, key, n, inverse, *_, identity, _ = OS.unpack_from(data)
        end = OS.size + n
        raw = recover(data[OS.size : end], data[end : end + inverse])
        assert hashlib.sha256(raw).digest() == identity
        for family in (1, 2):
            label = labels.pop((key, identity, family))
            version = label.split(b" ", 1)[0].decode()
            cas = key >> 24 == 0x1E
            assert label == profile_label(version, cas, exact=key >> 24 == 0x1F)
            index = R2023[version][0] + sdk_slot(key >> 24) if version in R2023 else None
            img = unpack(files, Path(path.name), family=family)
            assert img[32:36] == raw[32:36]
            check_gate(img, family == 1, index is None)
            cpu = fixture(img)
            if family == 1 and index is not None:
                table = select(cpu, bind_columns(cpu, content, cas or key >> 24 == 0x1F), index)
                check_orientation(cpu, index)
            else:
                table = select(cpu, content, index)
            detail = (
                f"SDK {index}, {exercise(cpu, table, raw)} original entries, memcpy/memcmp OK"
                if table
                else "N/A, optional source skipped"
            )
            print(f"{path.name}, family {family}: {detail}")
    assert not labels


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("resource", type=Path)
    args = parser.parse_args()
    check(args.build, args.resource)
