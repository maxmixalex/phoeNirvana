"""Run the first-generation clock and synchronous copy providers under ARM926."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.boot import BASE
from cx_guest.early import (
    CALLBACK_TABLE,
    CLOCK,
    CLOCKS,
    CURRENT,
    DIVIDE,
    GPIO_DISPATCH,
    RTC_READ,
    SLOT,
    SLOT_READS,
    TRANSFER,
    providers,
)
from cx_guest.native import CREATE, TIMER, timers

SP = 0x127FF000
RETURN = 0x127FE000
CALLBACK = RETURN + 4
RAM = 0x12810000
PMU = 0x900B0024


def verify(work: Path, out: Path) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(0x127F0000, 0x70000)
    cpu.mem_map(PMU & ~4095, 4096)
    cpu.mem_map(CALLBACK_TABLE & ~4095, 4096)
    cpu.mem_map(BASE, 0x41000)
    cpu.mem_map(SLOT & ~4095, 4096)
    cpu.mem_map(CURRENT & ~4095, 4096)
    cpu.mem_map(0x90090000, 4096)
    cpu.mem_map(SLOT_READS[0] & ~4095, 4096)
    cpu.mem_map(DIVIDE & ~4095, 4096)
    with (work / "entry.bin").open("rb") as f:
        cpu.mem_write(BASE, f.read(0x41000))
        f.seek((DIVIDE & ~4095) - BASE)
        cpu.mem_write(DIVIDE & ~4095, f.read(4096))
    args = providers(work, out)
    for i in range(0, len(args), 3):
        flag, address, value = args[i : i + 3]
        dest = int(address, 0)
        if dest == 0x10429E70:
            continue
        cpu.mem_write(
            dest, Path(value).read_bytes() if flag == "--load" else struct.pack("<I", int(value, 0))
        )
    cpu.mem_write(CALLBACK, struct.pack("<I", 0xE12FFF1E))  # return to provider

    def pending() -> int:
        return int.from_bytes(cpu.mem_read(CALLBACK_TABLE, 4), "little")

    def call(pc: int, *argv: int) -> int:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
        for i, v in enumerate(argv):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, v)
        cpu.emu_start(pc, RETURN, count=250000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 0xFF == 0x13
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    # A new timer must reach the native constructor with the same stack.
    # Stand in only for the tail, which otherwise needs a running kernel.
    cpu.mem_map(CREATE & ~4095, 4096)
    cpu.mem_write(CREATE + 4, struct.pack("<2I", 0xE3A00007, 0xE8BD81F0))
    code = timers(work, out)
    cpu.mem_write(TIMER, Path(code[2]).read_bytes())
    cpu.mem_write(CREATE, struct.pack("<I", int(code[-1], 0)))
    obj = bytearray(96)
    for magic, enabled, owner, timer_result in (
        (0, 0, 0, 7),
        (0x54494D45, 0, RAM, 7),
        (0x54494D45, 1, RAM + 16, 7),
        (0x54494D45, 1, RAM, 0xFFFFFFDD),
    ):
        for index, num in ((12, magic), (32, enabled), (56, owner)):
            struct.pack_into("<I", obj, index, num)
        cpu.mem_write(RAM, bytes(obj))
        assert call(CREATE, RAM) == timer_result
        assert cpu.mem_read(RAM, len(obj)) == obj

    # A task must still go through the guest lock. The live high-level
    # interrupt handler must not enter its blocking wait path.
    cpu.mem_write(RTC_READ + 4, struct.pack("<2I", 0xE3A00001, 0xE8BD8010))
    cpu.mem_write(CURRENT, struct.pack("<I", RAM))
    for magic in (0x5441534B, 0x48495352):
        cpu.mem_write(RAM + 12, struct.pack("<I", magic))
        for counter in (0, 0x55AAFF01, 0xFFFFFFFF):
            cpu.mem_write(0x90090000, struct.pack("<I", counter))
            assert call(RTC_READ) == (counter if magic == 0x48495352 else 1)
            assert cpu.mem_read(0x90090000, 4) == struct.pack("<I", counter)

    # Exercise the direct call's input and error paths independently
    # of the model's physical accessory state.
    def query_gpio(cpu: un.Uc, pc: int, size: int, context: object) -> None:
        req = cpu.reg_read(arm.UC_ARM_REG_R0)
        packet = struct.unpack("<4I", cpu.mem_read(req, 16))
        assert packet[:2] == (1007, 0) and packet[3] == 5
        if result >= 0:
            cpu.mem_write(req + 12, struct.pack("<I", result))
        cpu.reg_write(arm.UC_ARM_REG_R0, min(0, result) & 0xFFFFFFFF)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    cpu.hook_add(un.UC_HOOK_CODE, query_gpio, begin=GPIO_DISPATCH, end=GPIO_DISPATCH)
    for result in (-6, 0, 1):
        assert call(SLOT, 5) == (result & 0xFFFFFFFF)

    for config, freq in (
        (0x0F1002, (90_000_000, 45_000_000, 22_500_000, 180_000_000)),
        (0x161002, (132_000_000, 66_000_000, 33_000_000, 264_000_000)),
        (0x0F2000, (90_000_000, 30_000_000, 15_000_000, 180_000_000)),
        (0x40000100, (24_000_000, 12_000_000, 6_000_000, 48_000_000)),
    ):
        cpu.mem_write(PMU, struct.pack("<I", config))
        assert tuple(call(CLOCK, i + 1) for i in range(4)) == freq
        assert tuple(call(site) for site, _ in CLOCKS) == tuple(
            x for x in reversed(freq[:3]) for _ in range(2)
        )
        assert cpu.mem_read(PMU, 4) == struct.pack("<I", config)
    assert call(TRANSFER + 0x220) == 0 and pending() == 0

    callbacks: list[tuple[int, int, int]] = []

    def completed(cpu: un.Uc, pc: int, size: int, context: object) -> None:
        callbacks.append(
            (cpu.reg_read(arm.UC_ARM_REG_R0), cpu.reg_read(arm.UC_ARM_REG_R1), pending())
        )

    cpu.hook_add(un.UC_HOOK_CODE, completed, begin=CALLBACK, end=CALLBACK)
    data = bytes(range(251)) * 1232
    cpu.mem_write(SP, struct.pack("<II", CALLBACK, 0x11223344))
    for channel, (source, dest, size) in enumerate(
        ((4, 153604, 153600), (13, 7, 113), (7, 13, 113), (64, 64, 16), (11, 32, 0), (12, 256, 123))
    ):
        cpu.mem_write(RAM, data)
        expected = bytearray(data)
        expected[dest : dest + size] = data[source : source + size]
        callbacks.clear()
        assert call(TRANSFER + 0x54, channel, RAM + source, RAM + dest, size) == 0
        assert cpu.mem_read(RAM, len(data)) == expected
        assert callbacks == [(1, 0x11223344, 0)]
        assert call(TRANSFER) == call(TRANSFER + 0x0C, channel) == 0
    callbacks.clear()
    cpu.mem_write(CALLBACK_TABLE, struct.pack("<I", 2))
    assert call(TRANSFER) == 2 and call(TRANSFER + 0x0C, 1) == 1
    assert call(TRANSFER + 0x1E0) == 2
    assert call(TRANSFER + 0x54, 1, RAM, RAM + 8, 4) == 0xFFFFFFFF
    assert call(TRANSFER + 0x54, 6, RAM, RAM + 8, 4) == 0xFFFFFFFF
    assert not callbacks and pending() == 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.work, Path(tmp))
    print(
        "Live PMU clock decode, six rate queries, WLAN errors, timer ownership, RTC, copy and callback tests passed"
    )
