"""Run the guest filesystem adapter against a local 6.4.0.74 non-CAS Home RAM copy.

Usage: python tools/cx_guest/check_storage.py --ram /path/to/live/ram
The input must be the 64 MiB guest RAM at an idle Home screen, after startup.
No flash image, project payload, launcher or physical device is involved.
"""

import argparse
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

SOURCE = Path(__file__).resolve().parents[2] / "src/lifecycle/cx64"
BASE, SIZE = 0x10000000, 64 << 20
CODE, RECEIPT, STOP = 0x20000000, 0x20010000, 0x20020000

# Independent stock 6.4.0.74 non-CAS observations for the test oracle.
CURRENT, EXECUTE, VFS_TASKS = 0x11430858, 0x11430860, 0x1146297C
MOUNT, DRIVE, VFS = 0x11462FD0, 0x113AC724, 0x114632F0
SEM_TAKE, SEM_RELEASE, VOLUME_WRITE = 0x103A6A8C, 0x103A6944, 0x104D1324


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def build(compiler: str, elf: Path) -> None:
    subprocess.run(
        [
            compiler,
            "-std=c11",
            "-Os",
            "-marm",
            "-mcpu=arm926ej-s",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables",
            "-nostdlib",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-DPN_GUEST_CAS=0",
            "-DPN_GUEST_RAM_MIB=64",
            f"-Wl,-Ttext={CODE:#x},--entry=pnns_cx64_acquire,--build-id=none",
            str(SOURCE / "cx64_namespace.c"),
            str(SOURCE / "cx64_fs_sync.c"),
            "-o",
            str(elf),
        ],
        check=True,
    )


class Fixture:
    def __init__(self, ram: Path, elf: Path) -> None:
        require(ram.stat().st_size == SIZE, "need a 64 MiB 6.4.0.74 non-CAS RAM copy")
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        cpu.mem_map(BASE, SIZE)
        cpu.mem_write(BASE, ram.read_bytes())
        cpu.mem_map(CODE, STOP + 4096 - CODE)
        with elf.open("rb") as stream:
            image = ELFFile(stream)
            self.symbols = {
                s.name: int(s["st_value"])
                for s in image.get_section_by_name(".symtab").iter_symbols()
            }
            for segment in image.iter_segments():
                if segment["p_type"] == "PT_LOAD" and segment["p_memsz"]:
                    address = segment["p_vaddr"]
                    require(
                        address >= CODE and address + segment["p_memsz"] <= RECEIPT,
                        "unexpected fixture extent",
                    )
                    cpu.mem_write(address, segment.data())

        # An idle CPU has no current task. Borrow the first registered VFS
        # task and provide a fresh stack inside its original virtual bounds.
        self.task = self.word(VFS_TASKS)
        require(
            BASE <= self.task < BASE + SIZE - 0x60 and self.word(self.task + 12) == 0x5441534B,
            "guest has no registered filesystem task",
        )
        low, self.stack = self.word(self.task + 0x24), self.word(self.task + 0x28)
        require(0x18000000 <= low < self.stack < 0x18100000, "unexpected task stack")
        floor = low & ~4095
        cpu.mem_map(floor, ((self.stack + 4096) & ~4095) - floor)
        self.put(CURRENT, self.task)
        self.put(EXECUTE, self.task)
        self.drive = self.word(DRIVE)
        self.volume = self.word(self.drive + 8)
        self.write_status = 0
        self.hits: Counter[int] = Counter()
        cpu.hook_add(UC_HOOK_CODE, self.track)

    def word(self, address: int) -> int:
        return int.from_bytes(self.cpu.mem_read(address, 4), "little")

    def put(self, address: int, value: int) -> None:
        self.cpu.mem_write(address, struct.pack("<I", value))

    def track(self, cpu: Uc, pc: int, _size: int, _user: object) -> None:
        if pc in (SEM_TAKE, SEM_RELEASE, VOLUME_WRITE):
            self.hits[pc] += 1
        if pc == VOLUME_WRITE:
            # Keep the stock REL dispatcher and every lock operation. Only
            # the final write is simulated. No peripheral is mapped.
            require(cpu.reg_read(UC_ARM_REG_R0) == self.volume, "wrong volume")
            cpu.reg_write(UC_ARM_REG_R0, self.write_status)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def call(self, name: str, expected: int = 0) -> None:
        cpu = self.cpu
        cpu.reg_write(UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(UC_ARM_REG_SP, self.stack)
        cpu.reg_write(UC_ARM_REG_LR, STOP)
        cpu.reg_write(UC_ARM_REG_R0, RECEIPT)
        cpu.emu_start(self.symbols[name], STOP, count=200000)
        result = cpu.reg_read(UC_ARM_REG_R0)
        require(
            cpu.reg_read(UC_ARM_REG_PC) == STOP and cpu.reg_read(UC_ARM_REG_SP) == self.stack,
            f"{name} did not return normally",
        )
        require(result == expected & 0xFFFFFFFF, f"{name} returned {result:#x}")
        require(cpu.reg_read(UC_ARM_REG_CPSR) & 0xC0 == 0, f"{name} left interrupts masked")

    def resource(self) -> None:
        # Synthetic slot zero within a private copy of the stock file table.
        # A stale CAS archive must count as an active file on a non-CAS guest.
        table = self.word(0x113AC61C)
        slot = self.word(table + 4)
        require(self.word(slot + 0x35C) == 0, "expected an unused file slot")
        original = bytes(self.cpu.mem_read(slot, 0x368))
        self.cpu.mem_write(slot, bytes(0x368))
        self.put(slot + 0x354, table)
        self.put(slot + 0x358, self.word(MOUNT + 20) >> 16)
        self.put(slot + 0x35C, 1)
        self.put(slot + 0x364, self.task)
        self.cpu.mem_write(slot + 0x254, b"\\phoe-os.tcc2\0")
        self.call("pnns_cx64_acquire", -5704)
        self.cpu.mem_write(slot + 0x254, b"\\phoe-os.tco2\0")
        self.call("pnns_cx64_acquire")
        require(self.word(RECEIPT + 88) == slot, "read-only resource was not recognized")
        self.call("pnns_cx64_release")
        self.cpu.mem_write(slot, original)

    def run(self) -> None:
        preemption = self.cpu.mem_read(self.task + 0x1B, 1)
        self.call("pnns_cx64_acquire")
        require(
            self.word(self.drive + 0x14) == self.task and self.word(self.drive + 0x18) == 1,
            "incorrect drive ownership",
        )
        self.call("pnns_cx64_release")
        require(
            self.word(self.drive + 0x14) == self.word(self.drive + 0x18) == 0,
            "drive ownership leaked",
        )
        require(self.cpu.mem_read(self.task + 0x1B, 1) == preemption, "preemption changed")
        self.cpu.mem_write(RECEIPT, bytes(256))
        self.resource()
        self.put(VFS + 24, 0)
        self.call("pnns_cx64_acquire", -5702)
        self.put(VFS + 24, 1)
        self.put(MOUNT + 16, 2)
        self.call("pnfs_cx64_sync", -5503)
        self.put(MOUNT + 16, 1)
        require(self.hits[VOLUME_WRITE] == 0, "write attempted on busy mount")
        self.write_status = 4
        self.call("pnfs_cx64_sync", -5507)
        require(self.word(RECEIPT + 36) == self.write_status, "write error lost")
        self.write_status = 0
        self.call("pnfs_cx64_sync")
        require(self.hits[VOLUME_WRITE] == 2, "incorrect commit count")
        require(self.hits[SEM_TAKE] == self.hits[SEM_RELEASE] > 0, "unbalanced semaphores")
        print(
            f"PASS: namespace and sync, {self.hits[SEM_TAKE]} native semaphore pairs, "
            "simulated volume writes only."
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ram", type=Path, required=True)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        elf = Path(temp) / "fixture.elf"
        build(args.compiler, elf)
        Fixture(args.ram, elf).run()


if __name__ == "__main__":
    main()
