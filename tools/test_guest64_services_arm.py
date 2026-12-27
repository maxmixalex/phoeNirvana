"""Execute 6.x NavNet startup paths in RAM, without physical USB or flash I/O."""

import argparse
import struct
import sys
from pathlib import Path
from typing import NamedTuple

import unicorn as un
from unicorn import arm_const as arm

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
from phoeplatform.guest64_services import omit_os_install

BASE = 0x10000000


class Calls(NamedTuple):
    sites: tuple[int, int]
    logger: int
    register: int
    handler: int
    following: int
    file_start: int
    file_register: int
    file_callback: int


# Independent call boundaries for the two reference guests.
CAS = Calls(
    (0x1003A0C4, 0x1003A1E4),
    0x100CF68C,
    0x100BAF44,
    0x100BCEDC,
    0x100B722C,
    0x10039FF8,
    0x100C7D10,
    0x1003B540,
)
NONCAS = Calls(
    (0x10039FB4, 0x1003A0D4),
    0x100CF994,
    0x100BB24C,
    0x100BD1E4,
    0x100B7540,
    0x10039EE8,
    0x100C8018,
    0x1003B430,
)


def boundaries(version: str, noncas: bool) -> Calls:
    # Measured independently in the stock entry captures. The file callbacks
    # and service registration functions move in two separate code blocks.
    base = NONCAS if noncas else CAS
    if version == "6.4.0.74":
        return base
    if version == "6.3.0.119":
        files, services = -20, 28
    elif version == "6.2.0.333":
        files, services = (-36, 16) if noncas else (-24, 12)
    else:
        raise ValueError("unknown service layout")
    return Calls(
        (base.sites[0] + files, base.sites[1] + files),
        base.logger + services,
        base.register + services,
        base.handler + services,
        base.following + services,
        base.file_start + files,
        base.file_register + services,
        base.file_callback + files,
    )


def exercise(image: bytes, calls: Calls, *, enabled: bool) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 32 << 20)
    cpu.mem_write(BASE, image)
    cpu.reg_write(arm.UC_ARM_REG_SP, 0x11F00000)
    # Stub just the diagnostic logger. Stop at the service registration
    # boundary or at the first subsequent native initializer.
    cpu.mem_write(calls.logger, struct.pack("<I", 0xE12FFF1E))
    for site in calls.sites:
        target = calls.register if enabled else calls.following
        cpu.emu_start(site, target, count=60)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == target
        if enabled:
            assert cpu.reg_read(arm.UC_ARM_REG_R0) == 0x4080
            assert cpu.reg_read(arm.UC_ARM_REG_R2) == calls.handler
        else:
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == calls.sites[0] + 0x18
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == 0x11F00000

    # Execute native File registration both before and after service selection.
    cpu.reg_write(arm.UC_ARM_REG_R7, 0x11100000)
    cpu.emu_start(calls.file_start, calls.file_register, count=8)
    assert cpu.reg_read(arm.UC_ARM_REG_PC) == calls.file_register
    assert cpu.reg_read(arm.UC_ARM_REG_R0) == 0x4060
    assert cpu.reg_read(arm.UC_ARM_REG_R3) == calls.file_callback


def select_services(original: bytes, calls: Calls) -> bytes:
    candidate = bytearray(original)
    edits = []

    def patch(site: int, old: bytes, new: bytes, reason: str) -> None:
        edits.append(site)
        off = site - BASE
        assert len(old) == len(new) == 4
        assert candidate[off : off + 4] == old
        candidate[off : off + 4] = new

    # A mismatched fallback must leave the normal path untouched as well.
    altered = calls.sites[1] + 4 - BASE
    candidate[altered] ^= 1
    try:
        omit_os_install(candidate, patch)
    except ValueError:
        assert not edits
    else:
        raise AssertionError("accepted an incompatible fallback initializer")
    candidate[altered] ^= 1
    omit_os_install(candidate, patch)
    assert tuple(edits) == calls.sites
    return bytes(candidate)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--baseline", action="store_true", help="input predates service selection")
    parser.add_argument(
        "--noncas", action="store_true", help="check non-CAS reference call boundaries"
    )
    parser.add_argument(
        "--version", choices=("6.2.0.333", "6.3.0.119", "6.4.0.74"), default="6.4.0.74"
    )
    args = parser.parse_args()
    calls = boundaries(args.version, args.noncas)
    # Also accept a full 64 MiB reference RAM capture. All test calls and
    # their dependencies are in the first 32 MiB.
    with args.runtime.open("rb") as f:
        original = f.read(32 << 20)
    if args.baseline:
        exercise(original, calls, enabled=True)
        original = select_services(original, calls)
    exercise(original, calls, enabled=False)
    print("Both guest startup paths omit InstallOS, native File setup retained")


if __name__ == "__main__":
    main()
