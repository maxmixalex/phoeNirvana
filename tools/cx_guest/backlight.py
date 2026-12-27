"""Bind the first-generation PWM to the 6.4 display brightness service."""

import struct
import subprocess
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.boot import BASE, BUILD, ROOT

POWER = ROOT / "src/cx_power"
CONTROL = 0x116C1000
PANEL = 0x116C2000
SERVICE = 0x10BEFB98


def capture(live: Path, out: Path) -> bytes:
    """Run the stock-side panel capture on its initialized RAM image."""
    elf = out.resolve() / "capture_panel.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            "-ffunction-sections",
            "-Wl,--gc-sections,-Ttext=0x12000000,--entry=cx_capture_backlight",
            POWER / "stock.c",
            "-o",
            elf,
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    entry = struct.unpack_from("<I", elf.read_bytes(), 24)[0]
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    # The stock reader only touches the OS layout marker and panel state.
    with live.open("rb") as f:
        for page in (BASE, 0x10024000, 0x11349000):
            f.seek(page - BASE)
            cpu.mem_map(page, 4096, un.UC_PROT_READ)
            cpu.mem_write(page, f.read(4096))
    cpu.mem_map(0x900F0000, 4096, un.UC_PROT_READ)
    cpu.mem_map(0x12000000, 0x10000)
    cpu.mem_write(0x12000000, binary.read_bytes())
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
    cpu.reg_write(arm.UC_ARM_REG_SP, 0x1200F000)
    cpu.reg_write(arm.UC_ARM_REG_LR, 0x1200FF00)
    cpu.reg_write(arm.UC_ARM_REG_R0, 0x1200E000)
    cpu.emu_start(entry, 0x1200FF00, count=8000)
    if cpu.reg_read(arm.UC_ARM_REG_PC) != 0x1200FF00 or cpu.reg_read(arm.UC_ARM_REG_R0):
        raise ValueError("stock backlight calibration unavailable")
    return bytes(cpu.mem_read(0x1200E000, 32))


def backlight(work: Path, out: Path, live: Path) -> list[str]:
    """Only change the class-27 control binding, leaving probe selection to the board."""
    with (work / "entry.bin").open("rb") as f:
        for address, expected in (
            (SERVICE - 0x24, 0x10BEFBB0),
            (SERVICE - 12, 27),
            (SERVICE, 0x10004E48),
        ):
            f.seek(address - BASE)
            if f.read(4) != struct.pack("<I", expected):
                raise ValueError(f"unexpected backlight service at {address:#x}")
    binary = compile_light(out)
    data = bytearray(binary.read_bytes())
    data[PANEL - CONTROL :] = capture(live, out)
    binary.write_bytes(data)
    return ["--load", hex(CONTROL), str(binary), "--set32", hex(SERVICE), hex(CONTROL)]


def compile_light(out: Path) -> Path:
    elf = out.resolve() / "cx_guest_backlight.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            "-ffunction-sections",
            "-fdata-sections",
            f"-Wl,--gc-sections,-T,{POWER / 'cx_guest_backlight.ld'}",
            POWER / "cx_guest_backlight.c",
            POWER / "handoff.c",
            "-o",
            elf,
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    data = bytearray(binary.read_bytes())
    if len(data) != PANEL - CONTROL + 32:
        raise ValueError("invalid backlight input area")
    return binary


def install_light(image: bytearray, out: Path) -> None:
    """Replace the driver only. The launcher fills in this unit's panel data."""
    if struct.unpack_from("<I", image, SERVICE - BASE)[0] != CONTROL:
        raise ValueError("unexpected paired class-27 binding")
    size = PANEL - CONTROL
    image[CONTROL - BASE : PANEL - BASE] = compile_light(out).read_bytes()[:size]
