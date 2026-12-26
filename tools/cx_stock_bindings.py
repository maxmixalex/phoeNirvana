"""Decode an initialized stock CX file system for the existing PNST and REL adapters.

The resulting header carries firmware symbols, never a RAM dump or open handles.
This command does not copy code into the guest or retire the original OS.
"""

import argparse
import struct
from pathlib import Path

BASE = 0x10000000
CX450 = 0x103B1860
OPERATIONS = {
    "MOUNT": 1,
    "UNMOUNT": 2,
    "OPEN": 4,
    "READ": 5,
    "WRITE": 6,
    "SEEK": 7,
    "CLOSE": 8,
    "ATTRIBUTES": 12,
    "FLUSH": 14,
    "MKDIR": 15,
}
# These are ARM symbol and literal-load sites for the live 4.5.0 stock driver.
# Do not extrapolate a code or data delta from a different OS release.
FUNCTIONS = {
    "VFS_INIT": 0x10445D60,
    "SET_OPTION": 0x10447B84,
    "FX_OP0": 0x1044883C,
    "FX_OP1": 0x104488E4,
    "FX_OP2": 0x104489C0,
    "FX_OP3": 0x10448ABC,
    "FX_OP4": 0x10448C9C,
    "DEVICE_INIT": 0x104493AC,
    "CAPACITY": 0x1044B774,
    "DISK_INFO": 0x1044B7CC,
    "VBF_CREATE": 0x1044C55C,
    "VBF_DESTROY": 0x1044C9B8,
    "FIM_CREATE": 0x104530FC,
    "FIM_DESTROY": 0x10453664,
    "FML_CREATE": 0x10454890,
    "FML_DESTROY": 0x10454CA4,
    "GEOMETRY": 0x1045673C,
    "NAND_SAMPLE": 0x10461670,
}
LOADS = {
    "VBF_SLOT": 0x1044C5D4,
    "VBF_AUX_SLOT": 0x1044CC44,
    "FIM_SLOT": 0x10453148,
    "FML_SLOT": 0x104548D4,
    "FML_AUX_SLOT": 0x10454958,
    "FML_COUNT_SLOT": 0x10454B9C,
    "FML_CURRENT_SLOT": 0x10454AC0,
    "NTM_INTERFACE": 0x10461294,
    "FX_MOUNT": 0x10444B0C,
    "FX_DESCRIPTOR": 0x10446928,
    "FX_REGISTRY": 0x10446738,
    "FX_DRIVER_SLOT": 0x1044894C,
}


def word(data: bytes, addr: int) -> int:
    if not BASE <= addr <= BASE + len(data) - 4 or addr & 3:
        raise ValueError("unaligned or missing stock memory")
    return int(struct.unpack_from("<I", data, addr - BASE)[0])


def literal(data: bytes, pc: int) -> int:
    ins = word(data, pc)
    if ins & 0xFFFF0000 != 0xE59F0000:
        raise ValueError(f"expected stock literal at {pc:#x}")
    return word(data, pc + 8 + (ins & 4095))


def call(data: bytes, pc: int) -> int:
    ins = word(data, pc)
    if ins >> 24 != 0xEB:
        raise ValueError(f"expected ARM call at {pc:#x}")
    return pc + 8 + (((ins & 0xFFFFFF) ^ 0x800000) - 0x800000) * 4


def rel_table(data: bytes, constructor: int) -> tuple[int, ...]:
    """The same registration layout is used by 3.1 and 4.5."""
    entries = []
    for index in range(27):
        pc = constructor + 16 + 8 * index
        if word(data, pc) != 0xE59F3100 - index * 4 or word(data, pc + 4) != (
            0xE50B3078 - index * 4
        ):
            raise ValueError(f"REL registration changed at slot {index}")
        entry = literal(data, pc)
        if not BASE <= entry < constructor or entry & 3:
            raise ValueError("invalid REL entry")
        entries.append(entry)
    return tuple(entries)


def bindings(data: bytes) -> dict[str, int]:
    signature = word(data, BASE + 32)
    if signature != CX450:
        raise ValueError("expected CX non-CAS 4.5.0.1180")
    table = rel_table(data, 0x10470CF0)
    flush = table[OPERATIONS["FLUSH"]]
    physical = FUNCTIONS | {key: literal(data, pc) for key, pc in LOADS.items()}
    ntm = physical["NTM_INTERFACE"]
    controller, aperture, select = (word(data, ntm + n) for n in (0, 4, 8))
    if controller != 0x8FFF1000 or aperture != 0x81000000 or select & 65535 != 1:
        raise ValueError("expected an initialized NTM")
    if call(data, 0x10001384) != physical["SET_OPTION"]:
        raise ValueError("wrong device option setter")
    physical.update(
        REL_INIT=table[0],
        REL_FLUSH=flush,
        REL_READY=call(data, flush + 0x18),
        REL_RESOLVE=call(data, flush + 0x50),
        REL_RELEASE=call(data, flush + 0xDC),
        FIM_CALLBACK=word(data, word(data, literal(data, physical["FIM_CREATE"] + 0x30))),
        CONTROLLER=controller,
        APERTURE=aperture,
    )
    return {
        "PNR_STOCK31_SELECTION": signature,
        **{"PNR31_" + name: addr for name, addr in physical.items()},
        "PN_STOCK31_SIGNATURE": signature,
        "PN_STOCK31_PRODUCT": 0x100,
        "PN_STOCK31_RAM": 64 << 20,
        **{"PN_STOCK31_" + name: table[slot] for name, slot in OPERATIONS.items()},
    }


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ram", type=Path)
    cli.add_argument("header", type=Path)
    args = cli.parse_args()
    try:
        symbols = bindings(args.ram.read_bytes())
        with args.header.open("x", encoding="ascii") as fp:
            for name, value in symbols.items():
                fp.write(f"#define {name} {value:#010x}u\n")
    except (OSError, ValueError) as exc:
        cli.error(str(exc))


if __name__ == "__main__":
    main()
