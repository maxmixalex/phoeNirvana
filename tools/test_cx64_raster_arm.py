"""Differential ARM926 check of rows from a built --fast-raster runtime.json."""

import argparse
import json
import random
from pathlib import Path

from cx64_raster import BASE, ROWS
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_CPU_ARM_926

BUF = 0x20000000
DATA = random.Random(22).randbytes(8192)
WIDTHS = (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 159, 160, 319, 320)


def execute(
    addr: int, code: bytes, rows: list[tuple[dict[int, int], tuple[int, ...]]]
) -> list[tuple[bytes, list[int]]]:
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(addr & ~4095, 4096)
    cpu.mem_write(addr, code)
    cpu.mem_map(BUF, len(DATA))
    results = []
    for registers, live in rows:
        cpu.mem_write(BUF, DATA)
        for reg in range(15):
            cpu.reg_write(UC_ARM_REG_R0 + reg, registers.get(reg, 1000 + reg))
        cpu.emu_start(addr, addr + len(code), count=4000)
        assert cpu.reg_read(UC_ARM_REG_PC) == addr + len(code)
        results.append(
            (
                bytes(cpu.mem_read(BUF, len(DATA))),
                [cpu.reg_read(UC_ARM_REG_R0 + r) for r in live],
            )
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    args = parser.parse_args()
    report = json.loads(args.runtime.read_text())
    image = args.runtime.with_name("runtime.model.bin").read_bytes()
    for name, offset, size, *_ in ROWS:
        addr = BASE + offset
        patch = next(p for p in report["patches"] if p["address"] == addr)
        original = bytes.fromhex(patch["before"])
        replacement = image[offset : offset + size]
        assert replacement.hex() == patch["after"] and replacement != original
        rows: list[tuple[dict[int, int], tuple[int, ...]]]
        if name == ".fill":
            rows = [
                ({0: n, 2: BUF + 512 + d, 4: BUF}, (0, 2, 4, 5, 6, 8, 9, 10, 11, 13))
                for n in WIDTHS
                for d in (0, 2)
            ]
        else:
            src = BUF + 2048
            rows = [
                (
                    {0: src, 4: n, 6: cursor, 12: src + d},
                    (0, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13),
                )
                for n in WIDTHS
                for cursor in (0, 1)
                for d in (-4, 0, 4, 2048, 2050)
            ]
        expected = execute(addr, original, rows)
        actual = execute(addr, replacement, rows)
        for i, result in enumerate(actual):
            assert result == expected[i], (name, rows[i])
        print(f"{name}: {len(rows)} rows identical in memory and live registers")


if __name__ == "__main__":
    main()
