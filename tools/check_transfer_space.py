"""Run the packaged ARM PUT, node-info and critical-notice paths without USB hardware."""

import argparse
import struct
from pathlib import Path

import unicorn as un
from boot_package import unpack
from cx_guest.boot import BASE
from transfer_space import locate
from unicorn import arm_const as reg

INFO = 0x1153BF80
MIB = 1 << 20


def check_write_admission(cpu: un.Uc) -> None:
    """Enter via the registered FX routine, preserving normal handle validation."""
    site, resume, returned, stack = 0x11538084, 0x11538088, 0x11F00000, 0x11EF0000

    def stop(emulator: un.Uc, _pc: int, _size: int, _: object) -> None:
        emulator.emu_stop()

    watch = cpu.hook_add(un.UC_HOOK_CODE, stop, begin=resume, end=resume)
    for sparse, budget, start, count, read, allow in (
        (0, 0, 1, 1024, 0, True),
        (1, 0, 0, 1, 0, True),
        (1, 0, 1, 1, 1, True),
        (1, 0, 1, 1, 0, False),
        (1, 0, 33, 32, 0, True),
        (1, 0, 64, 2, 0, False),
        (1, 1, 32, 34, 0, False),
        (1, 2, 32, 34, 0, True),
        (1, 0, 1024, 2, 0, True),
        (1, 0, 40959, 1, 0, True),
        (1, 1275, 0, 40960, 0, False),
        (1, 1276, 0, 40960, 0, True),
    ):
        # Four backed blocks, including the boundary between bitmap words.
        cpu.mem_write(INFO - 192, struct.pack("<40I", 0x80000002, 1, *([0] * 37), 0x80000000))
        cpu.mem_write(INFO, struct.pack("<7I", sparse, 0, 0, 128 * MIB, 0, 0, budget))
        cpu.mem_write(stack, struct.pack("<I", read))
        cpu.reg_write(reg.UC_ARM_REG_R0, 1)
        cpu.reg_write(reg.UC_ARM_REG_R1, start)
        cpu.reg_write(reg.UC_ARM_REG_R3, count)
        cpu.reg_write(reg.UC_ARM_REG_LR, returned)
        cpu.reg_write(reg.UC_ARM_REG_SP, stack)
        cpu.emu_start(site, returned, count=24000)
        assert cpu.reg_read(reg.UC_ARM_REG_PC) == (resume if allow else returned)
        assert cpu.reg_read(reg.UC_ARM_REG_SP) == (stack - 16 if allow else stack)
        if allow:
            assert cpu.reg_read(reg.UC_ARM_REG_R1) == start
            assert cpu.reg_read(reg.UC_ARM_REG_R3) == count
        else:
            assert cpu.reg_read(reg.UC_ARM_REG_R0) == (-3035 & 0xFFFFFFFF)
    cpu.hook_del(watch)


def check(image: bytes) -> None:
    u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    u.ctl_set_cpu_model(reg.UC_CPU_ARM_926)
    u.mem_map(BASE, 32 * MIB)
    u.mem_write(BASE, image)
    u.reg_write(reg.UC_ARM_REG_CPSR, 0x13)
    check_write_admission(u)
    sp, table, buf, stop = 0x11D00000, 0x11C00000, 0x11B00000, 0x11E00000
    sites = locate(image)
    gate = sites.target(image)
    put = sites.put - 8
    callback = put + 0xF5C
    # syncHandlePut after ParseVarRqst: operation=2, vtable dispatch and
    # signed result test. Retain its own native error-to-wire conversion.
    dispatch = BASE + image.index(bytes.fromhex("0120a0e30fe0a0e1e8f198e500a8a0e14ac8b0e1")) + 8
    u.mem_write(table + 0x1E8, struct.pack("<I", callback))

    def target(addr: int) -> int:
        op = bytes(u.mem_read(addr, 4))
        assert op[3] == 0xEB
        return addr + 8 + 4 * int.from_bytes(op[:3], "little", signed=True)

    assert target(callback + 0x63C) == put
    # The only mocked transfer operations are logging, path verification,
    # UI/message transport and file open. Never replace the size check.
    skip = {
        target(callback + off)
        for off in (
            0x20,
            0x4C,
            0x50,
            0x5C,
            0x1C8,
            0x1D0,
            0x1E8,
            0x1F4,
            0x200,
            0x600,
            0x614,
            0x628,
            0x694,
            0x69C,
        )
    }
    skip.update((target(dispatch + 0x3A4), target(dispatch + 0x3B4)))
    notify = target(callback + 0x234)
    send_error = target(dispatch + 0x1F4)
    open_file = target(dispatch + 0x1C)
    free_service = target(target(gate + 4) + 0x20)
    events: list[tuple[str, int]] = []

    def service(cpu: un.Uc, pc: int, size: int, _: object) -> None:
        a = cpu.reg_read(reg.UC_ARM_REG_R0)
        b = cpu.reg_read(reg.UC_ARM_REG_R1)
        if pc == free_service:
            # NU_FreeSpace: sectors per cluster, bytes per sector, free count.
            cpu.mem_write(b, b"\1")
            cpu.mem_write(cpu.reg_read(reg.UC_ARM_REG_R2), struct.pack("<H", 2048))
            cpu.mem_write(cpu.reg_read(reg.UC_ARM_REG_R3), struct.pack("<I", 24 * MIB // 2048))
        elif pc == notify:
            assert a == 2
            events.append(("ui", b))
        elif pc in (open_file, send_error):
            events.append(("open", 0) if pc == open_file else ("error", b))
            cpu.emu_stop()
            return
        elif pc not in skip:
            return
        cpu.reg_write(reg.UC_ARM_REG_R0, 1)
        cpu.reg_write(reg.UC_ARM_REG_PC, cpu.reg_read(reg.UC_ARM_REG_LR))

    u.hook_add(un.UC_HOOK_CODE, service)

    def run(start: int, end: int = stop) -> int:
        u.reg_write(reg.UC_ARM_REG_SP, sp)
        u.reg_write(reg.UC_ARM_REG_LR, stop)
        u.emu_start(start, end, count=1000)
        assert u.reg_read(reg.UC_ARM_REG_PC) in (end, open_file, send_error)
        return int(u.reg_read(reg.UC_ARM_REG_R0))

    for sparse, host, budget, expected in (
        (0, 128 * MIB, 0, 24 * MIB),  # fixed
        (1, 0, 0, 0),  # no measured total
        (1, 0, 0xFFFFFFFF, 0),  # stale budget while measurement is unavailable
        (1, 128 * MIB, 0xFFFFFFFF, 24 * MIB),  # all holes backed
        (1, 128 * MIB, 18 * MIB, 18 * MIB),
        (1, 128 * MIB, 256000, 256000),
        (1, 128 * MIB, 255999, 255999),
        (1, 128 * MIB, 0, 0),
    ):
        u.mem_write(INFO, struct.pack("<5I", sparse, 0, 0, host, budget))
        assert run(sites.node_info, sites.node_info + 4) == expected
        assert run(sites.critical_notice - 4) == (5 if expected < 256000 else 0)
        for length in (expected, expected + 1, 23 * MIB, 0xFFFFFFFF):
            events.clear()
            u.reg_write(reg.UC_ARM_REG_R7, buf)
            u.reg_write(reg.UC_ARM_REG_R8, table)
            u.reg_write(reg.UC_ARM_REG_R9, buf)
            u.mem_write(sp + 0x3C, struct.pack("<I", length))
            run(dispatch - 0x24)
            assert events == (
                [("open", 0)] if length <= expected else [("ui", 0xFFFFFFFF), ("error", 1)]
            ), (length, expected, events)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files", type=Path)
    args = cli.parse_args()
    for path in sorted((args.files / "os").glob("*.pnos.tns")):
        for family in (1, 2):
            check(unpack(args.files, Path(path.name), family=family))
            print(path.name, family, "PUT, space and low-storage notice passed")
