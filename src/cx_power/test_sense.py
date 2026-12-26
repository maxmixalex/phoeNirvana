"""Run the packaged Zehn executable against a private initialized CX stock snapshot.

Pass sense.tns and the initialized OS 4.5.0.1180 DRAM image as arguments.
Only the report text is returned. Syscalls, GPIO and PWM are simulated.
"""

import argparse
import struct
from pathlib import Path

import unicorn as uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

CODE = 0x20000000
STOP = CODE + 0xF000
ARG = 0x21000000
BASE = 0x10000000
OUT = "/documents/CX sensor/read01.tns"


def run(body: bytes, ram: bytes, action: str):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    vm.ctl_set_cpu_model(UC_CPU_ARM_926)
    vm.mem_map(CODE, 65536, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_write(CODE, body)
    vm.mem_map(ARG, 65536, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_write(ARG, struct.pack("<I", ARG + 64))
    vm.mem_write(ARG + 64, b"/documents/CX sensor/sense.tns\0")
    # Only map the address pages containing the supported fields. Read-only
    # mapping makes any unintended OS, ADC or register write fail.
    for page in (0x10000000, 0x10024000, 0x1128E000, 0x11349000, 0x11363000, 0x11369000):
        vm.mem_map(page, 4096, uc.UC_PROT_READ)
        vm.mem_write(page, ram[page - BASE : page - BASE + 4096])
    if action == "other":
        vm.mem_write(BASE + 32, b"\0" * 4)
    if action == "no-panel":
        vm.mem_write(0x113498F8, b"\0" * 4)
    if action == "no-power":
        vm.mem_write(0x11369DC4 + 12, b"\0" * 4)
    for page in (0x90000000, 0x900F0000):
        vm.mem_map(page, 4096, uc.UC_PROT_READ)
    vm.mem_write(0x90000150, struct.pack("<3I", 0xC7, 0x91, 0x94))
    vm.mem_write(0x900F0020, struct.pack("<I", 386))
    vm.reg_write(UC_ARM_REG_SP, ARG + 0xF000)
    vm.reg_write(UC_ARM_REG_LR, STOP)
    vm.reg_write(UC_ARM_REG_R0, 1)
    vm.reg_write(UC_ARM_REG_R1, ARG)
    files = {OUT: "old"} if action == "existing" else {}
    dialogs = []
    opened = []

    def irq(m, n, _):
        assert n == 2
        num = int.from_bytes(m.mem_read(m.reg_read(UC_ARM_REG_PC) - 4, 3), "little")
        a, b, c, d = (
            m.reg_read(i) for i in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        )

        def string(p):
            return bytes(m.mem_read(p, 96)).split(b"\0")[0].decode()

        if num == 0:
            name = string(a)
            if string(b) == "wb":
                assert name not in files
                opened.append(name)
                result = 1
            else:
                assert string(b) == "rb"
                if name not in files:
                    m.mem_write(ARG + 16, struct.pack("<I", 13 if action == "denied" else 2))
                result = int(name in files)
        elif num == 2:
            assert d == 1 and b == 1 and c < 1536
            files[opened[-1]] = bytes(m.mem_read(a, c)).decode("ascii")
            result = c - int(action == "short")
        elif num == 30:
            dialogs.append(
                bytes(m.mem_read(c, 184)).decode("utf-16-le", errors="replace").split("\0")[0]
            )
            result = 0
        else:
            result = {0x200002: 1, 0x200009: 0, 0x20000C: 1, 14: 0, 61: ARG + 16, 3: 0}[num]
        m.reg_write(UC_ARM_REG_R0, result)

    vm.hook_add(uc.UC_HOOK_INTR, irq)
    vm.emu_start(CODE, STOP, count=200000)
    assert vm.reg_read(UC_ARM_REG_PC) == STOP
    rc = vm.reg_read(UC_ARM_REG_R0)
    assert len(dialogs) == 1
    if action in ("other", "denied", "short"):
        assert rc and not dialogs[0].startswith("Saved")
        if action != "short":
            assert not files
        return
    assert not rc
    name = OUT
    if action == "existing":
        assert files[OUT] == "old"
        name = OUT.replace("01", "02")
    assert opened == [name] and Path(name).name in dialogs[0]
    text = files[name]
    assert text.endswith("\nEnd\n")
    assert ("LCD kind duty midpoint step" in text) == (action != "no-panel")
    assert ("BattMon ready" in text) == (action != "no-power")
    if action != "no-power":
        assert "GPIO5 dir out in mask56 0 16 16" in text
        assert len([line for line in text.splitlines() if line.startswith("Filter")]) == 5
    if action == "normal":
        print(text, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sense", type=Path)
    parser.add_argument("ram", type=Path)
    args = parser.parse_args()
    image = args.sense.read_bytes()
    assert image[:36] == struct.pack("<4s8I", b"Zehn", 1, len(image), 0, 1, 0, len(image), 0, 268)
    with args.ram.open("rb") as f:
        data = f.read(0x136A000)
    for test in ("normal", "other", "existing", "denied", "short", "no-panel", "no-power"):
        run(image[36:], data, test)
    print("PASS 7 ARM measurement and save cases")
