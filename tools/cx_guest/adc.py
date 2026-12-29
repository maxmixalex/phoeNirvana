"""Use stock first-generation calibration with live guest ADC requests."""

import struct
import subprocess
from pathlib import Path

from cx_guest.boot import BASE, BUILD, ROOT

POWER = ROOT / "src/cx_power"
PROBE = 0x1153F400
CONTROL = 0x1153F480
STATE = 0x1153FF00
SIZE = 96


def capture(live: Path, out: Path) -> bytes:
    """Execute the same read-only calibration handoff used by the stock owner."""
    import unicorn as un
    from unicorn import arm_const as arm

    elf = out.resolve() / "capture.elf"
    src = POWER / "cx_capture_adc.c"
    subprocess.run(
        [*BUILD, "-Wl,-Ttext=0x12000000,--entry=cx_capture_adc", src, POWER / "stock.c", "-o", elf],
        cwd=ROOT,
        check=True,
    )
    binary = elf.with_suffix(".bin")
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x1400000, un.UC_PROT_READ)
    with live.open("rb") as f:
        block = f.read(0x1400000)
    if len(block) != 0x1400000:
        raise ValueError("expected initialized first-generation stock model memory")
    cpu.mem_write(BASE, block)
    # cx_read_stock also observes GPIO5. Neither GPIO nor any cached battery,
    # charger or supply flag is part of the returned calibration.
    cpu.mem_map(0x90000000, 4096, un.UC_PROT_READ)
    cpu.mem_map(0x12000000, 0x100000)
    cpu.mem_write(0x12000000, binary.read_bytes())
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
    cpu.reg_write(arm.UC_ARM_REG_SP, 0x120F0000)
    cpu.reg_write(arm.UC_ARM_REG_LR, 0x120FF000)
    cpu.reg_write(arm.UC_ARM_REG_R0, 0x120E0000)
    cpu.reg_write(arm.UC_ARM_REG_R1, 0x120E1000)
    cpu.emu_start(0x12000000, 0x120FF000, count=8000)
    if cpu.reg_read(arm.UC_ARM_REG_PC) != 0x120FF000 or cpu.reg_read(arm.UC_ARM_REG_R0):
        raise ValueError("stock calibration unavailable")
    return bytes(cpu.mem_read(0x120E0000, SIZE))


def _compile_adc(out: Path) -> Path:
    elf = out.resolve() / "cx_guest_adc.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            "-ffunction-sections",
            "-fdata-sections",
            f"-Wl,--gc-sections,-T,{POWER / 'cx_guest_adc.ld'}",
            POWER / "cx_guest_adc.c",
            POWER / "monitor.c",
            "-lgcc",
            "-o",
            elf,
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    if not SIZE <= binary.stat().st_size - (STATE - PROBE) <= 256:
        raise ValueError("invalid ADC input area")
    return binary


def install_adc(image: bytearray, out: Path) -> None:
    """Replace the paired driver. Calibration is still supplied by the launcher."""
    for addr, expected in ((0x10BEFAA8, PROBE), (0x10BEFB04, 4), (0x10BEFB10, CONTROL)):
        if struct.unpack_from("<I", image, addr - BASE)[0] != expected:
            raise ValueError(f"unexpected paired ADC binding at {addr:#x}")
    data = _compile_adc(out).read_bytes()
    image[PROBE - BASE : PROBE - BASE + len(data)] = data


def adc(work: Path, out: Path, live: Path) -> list[str]:
    """Only bind the guest's voltage/raw ADC provider. Keep native power policy."""
    with (work / "entry.bin").open("rb") as f:
        for addr, expected in ((0x10BEFAA8, 0x1007546C), (0x10BEFB04, 4), (0x10BEFB10, 0x100048C4)):
            f.seek(addr - BASE)
            if f.read(4) != struct.pack("<I", expected):
                raise ValueError(f"unexpected ADC service at {addr:#x}")
    binary = _compile_adc(out)
    data = bytearray(binary.read_bytes())
    data[STATE - PROBE : STATE - PROBE + SIZE] = capture(live, out)
    binary.write_bytes(data)
    return [
        "--load",
        hex(PROBE),
        str(binary),
        "--set32",
        "0x10befaa8",
        hex(PROBE),
        "--set32",
        "0x10befb10",
        hex(CONTROL),
    ]
