"""Select the stock CX scheduler and native VFS used for the live handoff."""

import argparse
from pathlib import Path

from cx_stock_bindings import BASE, CX450, bindings, literal, rel_table, word

# Literal loads in the scheduler, VFS registration and REL. Their values
# are global *addresses*. No task, volume or lock instances are exported.
LOADS = {
    "CURRENT": 0x10337B44,
    "EXECUTE": 0x10337B64,
    "PROTECT": 0x10337B3C,
    "DRIVERS": 0x1044376C,
    "MOUNTS": 0x10444B0C,
    "LOCKS": 0x10445D34,
    "FILES": 0x10446214,
    "TABLE_SLOT": 0x1046E154,
    "LIST_MUTEX": 0x1048C95C,
    "SERIAL_MUTEX": 0x1048C988,
    "DRIVE_HEAD": 0x1048CB8C,
    "SPECIAL_DRIVE": 0x1048CD00,
    "PNL_LOG_STATE": 0x1007E8A8,
    "PNL_LOG_STREAM": 0x1007E8B8,
    "PNL_LOG_QUEUE": 0x1007E7A0,
}
ENTRIES = {
    "PNL_NATIVE_PREEMPTION": 0x10337B30,
    "PNL_NATIVE_UNMOUNT": 0x104445A8,
    "PNL_NATIVE_MOUNT": 0x1044499C,
    "PNL_LOG_CLOSE": 0x1007E8A4,
    "PNL_LOG_REQUEST": 0x1007E720,
    "PNL_LOG_WORKER": 0x10081C68,
}


def tables(data: bytes) -> tuple[int, int]:
    """Locate the populated L1 in RAM and count contiguous identity sections."""
    matches = []
    for ttbr in range(BASE, BASE + len(data), 16384):
        if word(data, ttbr + 4 * (BASE >> 20)) != BASE | 0xC1E:
            continue
        end = BASE
        while end < BASE + len(data) and word(data, ttbr + 4 * (end >> 20)) == end | 0xC1E:
            end += 1 << 20
        if end > ttbr:
            matches.append((ttbr, end))
    if len(matches) != 1:
        raise ValueError("expected one active stock identity map")
    return matches[0]


def headers(data: bytes) -> tuple[str, str]:
    if len(data) != 64 << 20:
        raise ValueError("expected a CX RAM image")
    stock = bindings(data)
    ttbr, limit = tables(data)
    fixed = {name: literal(data, pc) for name, pc in LOADS.items()}
    # The descriptor conversion uses an LDRNE literal, conditional on fd != -1.
    if word(data, 0x10440678) != 0x159F3004:
        raise ValueError("unexpected descriptor conversion")
    fixed["PNL_LOG_DESCRIPTORS"] = word(data, 0x10440684)
    if not all(BASE <= addr < limit for addr in fixed.values()):
        raise ValueError("stock objects outside identity RAM")
    rel = rel_table(data, 0x10470CF0)
    ops = tuple(stock[f"PNR31_FX_OP{i}"] for i in range(5))
    mount, drivers = fixed["MOUNTS"], fixed["DRIVERS"]
    device = word(data, mount + 8)
    if (
        mount != stock["PNR31_FX_MOUNT"]
        or word(data, mount + 4) != drivers
        or word(data, mount) != drivers + 20
        or device != stock["PNR31_FX_DESCRIPTOR"] + 44
        or any(word(data, drivers + 20 + 4 * i) != op for i, op in enumerate(rel))
        or any(word(data, device + 4 * i) != op for i, op in enumerate(ops))
    ):
        raise ValueError("inconsistent stock REL or FX registration")
    fixed.update(
        PNL_STOCK_SELECTION=CX450,
        PNL_CX_EXACT_ABI=1,
        RAM_BASE=BASE,
        RAM_END=BASE + len(data),
        IDENTITY_END=limit,
        TTBR=ttbr,
        DEVICE=device,
        **ENTRIES,
    )
    lines = [f"#define {key} {value:#x}u" for key, value in fixed.items()]
    for name, arr in (("PNL_REL_OPS", rel), ("PNL_DEVICE_OPS", ops)):
        lines.append("#define " + name + " {" + ",".join(f"{v:#x}u" for v in arr) + "}")
    # Compare only the selected image word and the selected entry prologues.
    # The live guard validates every registered operation in the mounted tables.
    code = bytearray()
    ranges = []
    for pc, size in [(BASE + 32, 4), *((a, 32) for a in ENTRIES.values())]:
        ranges.append(f"{{{pc:#x}u,{size},{len(code)}}}")
        code.extend(data[pc - BASE : pc - BASE + size])
    expected = [
        "struct pnl_stock_range { uint32_t address,bytes,offset; };",
        "static const unsigned char pnl_stock_bytes[]={" + ",".join(map(str, code)) + "};",
        "static const struct pnl_stock_range pnl_stock_ranges[]={" + ",".join(ranges) + "};",
        f"#define PNL_STOCK_RANGE_COUNT {len(ranges)}u",
    ]
    return "\n".join(lines) + "\n", "\n".join(expected) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    selected, expected = headers(args.ram.read_bytes())
    args.directory.mkdir(exist_ok=True, parents=True)
    (args.directory / "cx-live-selected.h").write_text(selected)
    (args.directory / "expected_stock_code.h").write_text(expected)


if __name__ == "__main__":
    main()
