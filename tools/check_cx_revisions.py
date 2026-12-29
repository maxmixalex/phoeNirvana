"""Exercise early and late CX peripherals at the stock/guest boundary.

Run with PYTHONPATH=tools:host:tests and arm-none-eabi-gcc. No ROM is required
for the synthetic stock cache and peripheral tests. An optional build folder
selects the linked launcher and each shipped CX guest ADC implementation.
An optional inputs folder also verifies that the two private resident drivers
really contain the NAND device descriptors used by their quiesce paths.
Pass --stock once per Firebird directory with live RAM and its disk.raw to
repeat the handoff with the original monitor, calibration and LCD data.
"""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

import unicorn as uc
from boot_package import unpack
from check_host_models import BASE, CODE, Machine
from cx_guest.adc import POWER, PROBE, SIZE, STATE, _compile_adc
from cx_guest.boot import BUILD, ROOT
from cx_guest.check_adc import test_driver
from phoeplatform.board import inspect_board

OUT = 0x11A00000
POWER_CACHE = OUT + 512
PANEL = OUT + 1024
GPIO = 0x90000000
PWM = 0x900F0020


def inspect_features() -> None:
    """Offline reports must preserve unknown bits even on spare-stripped dumps."""
    for spare in (0, 64):
        data = bytearray(4096)
        struct.pack_into("<I", data, 0, 0x796EB03C)
        struct.pack_into("<H", data, 0x804 + spare, 0x10)
        for features, name in [(5, "A"), (0x85, "J"), (0x185, "W"), (0x205, "unknown")]:
            struct.pack_into("<II", data, 0x818 + spare, 0x4C9E5F91, features)
            board = inspect_board(bytes(data))
            assert (board.hardware, board.features) == (name, features)


def nand_driver(blob: bytes, cx: bool) -> None:
    """Find the manufacturer table by adjacent identifiers, independent of link base."""
    makers = (1, 0xAD, 0x2C, 0xEC, 0x20, 0x98) + ((0xC8,) if cx else ())
    tag = struct.pack("<I", 0xEC)
    at = blob.index(tag) - 3 * 12
    records = list(struct.iter_unpack("<III", blob[at : at + 12 * len(makers)]))
    assert tuple(r[0] for r in records) == makers
    # Descriptor arrays are contiguous immediately before their table.
    end = records[-1][1] + 8 * records[-1][2]
    bias = end - at
    supported = {}
    for maker, address, count in records:
        assert 0 < count < 128
        for n in range(count):
            device, flags, geometry = struct.unpack_from("<BB2xI", blob, address - bias + n * 8)
            if device == 0xA1:
                assert flags == 0x31
                supported[maker] = struct.unpack_from("<HH4xII", blob, geometry - bias)
    assert supported[0xEC] == (2048, 64, 128 << 20, 128 << 10)
    for maker in (0x98, 0xC8):
        assert (maker in supported) == cx
        if cx:
            assert supported[maker] == supported[0xEC]


def launcher(work: Path, build: Path | None) -> tuple[Machine, str]:
    if build:
        linked = build / "launcher"
        return Machine(linked / "launcher.elf", CODE, (linked / "launcher.bin").read_bytes()), "cx_"
    elf = work / "stock.elf"
    subprocess.run(
        [
            *BUILD,
            "-Wl,-Ttext=0x11b00000,--entry=cx_capture_adc",
            POWER / "cx_capture_adc.c",
            POWER / "stock.c",
            "-o",
            elf,
        ],
        cwd=ROOT,
        check=True,
    )
    binary = elf.with_suffix(".bin")
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    return Machine(elf, 0x11B00000, binary.read_bytes()), ""


def exercise(work: Path, build: Path | None, stock: list[Path]) -> None:
    machine, prefix = launcher(work, build)
    cpu = machine.cpu
    cpu.mem_map(PWM & ~4095, 4096, uc.UC_PROT_READ)
    controls = [(5, 0), (0x85, 0), (0x85, 1), (0x185, 0), (0x185, 1)]
    providers = set()
    if build:
        files = build / "files"
        for os in (files / "os").glob("*.pnos.tns"):
            raw = unpack(files, os.resolve(), family=1)
            providers.add(raw[PROBE - BASE : STATE - BASE + SIZE])
        assert providers
    else:
        providers.add(_compile_adc(work).read_bytes()[: STATE - PROBE + SIZE])

    def capture() -> int:
        return machine.call(prefix + "cx_capture_adc", OUT, POWER_CACHE)

    for path in stock:
        board = inspect_board(path / "disk.raw")
        assert board.model in ("cx", "cx-cas")
        with (path / "live").open("rb") as stream:
            raw = stream.read(0x1800000)
        assert len(raw) == 0x1800000
        cpu.mem_write(BASE, raw)
        if board.features & 0x80:
            cpu.mem_map(GPIO, 4096, uc.UC_PROT_READ)
        assert capture() == 0, path
        assert machine.call(prefix + "cx_capture_backlight", PANEL) == 0, path
        if board.features & 0x80:
            cpu.mem_unmap(GPIO, 4096)
        data = bytes(cpu.mem_read(OUT, SIZE))
        features, policy, nominal, reference = struct.unpack_from("<HHII", data)
        assert policy in (0, 1, 2)
        assert features == board.features
        for provider in providers:
            test_driver(provider[:-SIZE] + data)
        print(
            f"{board.model} {features:#05x} OS {machine.read(BASE + 32):#x}: "
            f"ADC {nominal}/{reference}, PWM {machine.read(PANEL + 4)}"
        )

    # The synthetic fixture targets a single ABI even when --stock spans others.
    machine.write(BASE + 32, 0x103B1860)
    machine.write(0x11363ACC, 0x4C9E5F91)
    machine.write(0x11369D30, 0x53454D41)
    machine.write(0x11369DD0, 0x45564E54)
    machine.write(0x11369EE0, 0x53454D41)
    machine.write(0x11369DDC, 1 << 16)
    machine.write(0x11369CF4, 1)
    machine.write(0x10024CF8, 0x11349890)
    machine.write(0x1134989C, 0x00F00140)
    machine.write(0x113498F8, 0x1134989C, 1)
    cpu.mem_write(0x113498A4, struct.pack("<8H", 282, 462, 362, 20, 286, 511, 386, 25))

    for index, (features, profile) in enumerate(controls):
        if index == 1:
            cpu.mem_map(GPIO, 4096, uc.UC_PROT_READ)
        gains = (1500 + index, 2000, 2000, 1000, 2000, 2000, 2000)
        calibration = (3000, 4000) * 7
        machine.write(0x11363AB0, features)
        machine.write(0x1128ECE8, 1000, 1000, *gains)
        machine.write(0x11369B54, *calibration, 1)
        machine.write(0x11369EFC, 0xFF if features == 5 else 1)
        machine.write(0x11349970, profile)
        midpoint, step = (386, 25) if profile else (362, 20)
        machine.write(0x11349910, midpoint, step)
        machine.write(0x11349900, step)
        machine.write(PWM, 0)  # the lamp might have been temporarily dimmed
        assert capture() == 0
        assert machine.read(POWER_CACHE + 50 * 4) == 1  # same low flag checked by handoff
        assert machine.call(prefix + "cx_capture_backlight", PANEL) == 0
        assert machine.read(PANEL) == profile and machine.read(PANEL + 4) == midpoint + step
        data = bytes(cpu.mem_read(OUT, SIZE))
        assert data == struct.pack("<24I", features, 1000, 1000, *gains, *calibration)
        for provider in providers:
            test_driver(provider[:-SIZE] + data)
        print(f"CX {features:#05x} PWM profile {profile}: stock capture and guest samples OK")

    machine.write(0x11363AB0, 0x105)
    assert capture() == 0xFFFFFFFF
    machine.write(0x11363AB0, 5)
    machine.write(0x1128ECF0, 0)
    assert capture() == 0xFFFFFFFF


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--stock", type=Path, action="append", default=[])
    args = parser.parse_args()
    inspect_features()
    if args.inputs:
        for folder in ("cas", "noncas"):
            nand_driver((args.inputs / folder / "resident.bin").read_bytes(), folder == "noncas")
        print("CX EC/A1, 98/A1 and C8/A1 geometry matched; CM retains EC/A1")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), args.build, args.stock)
