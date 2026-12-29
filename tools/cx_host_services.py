"""Resolve original TI CX host filesystem services in a mounted stock RAM capture.

Capture with the original loader and OS, prior to running phoeNirvana. Supply an
Ndless r2023 ndless/src/tools/MakeSyscalls/idc directory. The NU_Open,
NU_Close, NU_Truncate and flash_get_block_data_size SDK locations identify
the stock API. The OS word, boot record, original mounts, function tables
and ADC/NAND code windows come from the same capture. All values emitted
are firmware constants. No task pointer, unit ID or dump is exported.

Pass desktop RAM files (or directories containing live) to compare against
the launcher, or --emit for .inc and PN_STOCK_PROFILES entries for review.
The compiled reference release already has its own live.h and selected.h.

"""

import argparse
import re
import struct
import zlib
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import TypedDict

from cx_stock_bindings import BASE, CX450, OPERATIONS, call, literal, rel_table, word
from phoeplatform.board import identify_word

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "src/launcher_v2"


class Descriptor(TypedDict):
    os: int
    record: int
    ntm: int
    sample: int
    op: int
    release: int
    rel: tuple[int, ...]
    fx: list[int]
    live: dict[str, int]
    crc: list[int]


def sdk_file(sdk: Path, signature: int) -> Path:
    model = identify_word(signature)
    flavor = {"cx": "ncascx", "cx-cas": "cascx"}[model.model]
    names = (model.version, model.version.rsplit(".", 1)[0])
    for name in names:
        path = sdk / f"OS_{flavor}-{name}.idc"
        if path.is_file():
            return path
    raise ValueError(f"Missing SDK file for {model.model} {model.version}")


def check_table(macro: str, addresses: Sequence[int]) -> None:
    # Both compiled platform headers must describe precisely this ABI.
    text = (LAUNCHER / "pn_live_platform.h").read_text()
    (values,) = re.findall(r"#define " + macro + r" \{([^}]+)\}", text)
    base = [int(x, 16) for x in re.findall("0x[0-9a-fA-F]+", values)]
    if [x - base[0] for x in base] != [x - addresses[0] for x in addresses]:
        raise ValueError(f"{macro} has a different ABI")


def checked(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(what)


def sdk_entry(idc: Path) -> int:
    # 4.5.5's symbol file has two labels for NU_Open. Use the public API
    # group adjacent to NU_Close and NU_Truncate, not the internal helper.
    symbols: dict[str, set[int]] = {}
    for value, name in re.findall(
        r'\((0[xX][a-fA-F0-9]+),\s*"(NU_(?:Open|Close|Truncate))"', idc.read_text()
    ):
        symbols.setdefault(name, set()).add(int(value, 16))
    matches = [
        op
        for op in symbols["NU_Open"]
        if op - 0x58 in symbols["NU_Close"] and op - 0x228 in symbols["NU_Truncate"]
    ]
    checked(len(matches) == 1, "SDK file service locations disagree")
    return matches[0]


def sites(data: bytes, words: tuple[int, ...], end: int = 0x600000) -> list[int]:
    pattern = struct.pack(f"<{len(words)}I", *words)
    at = data.find(pattern, 0, end)
    result = []
    while at >= 0:
        if not at % 4:
            result.append(BASE + at)
        at = data.find(pattern, at + 4, end)
    return result


def unique(data: bytes, words: tuple[int, ...], end: int = 0x600000) -> int:
    matches = sites(data, words, end)
    checked(len(matches) == 1, f"{words[0]:08x} service count={len(matches)}")
    return matches[0]


def gui_dispatch(data: bytes) -> int:
    """Model stop after the active stock GUI task receives its first key."""
    matches = []
    # Argument order and the register used to keep the event differ by build.
    shapes = (
        (0xE1A01006, 0xE3A00001, 0xE1A05000),
        (0xE1A01005, 0xE3A00001, 0xE1A04000),
        (0xE3A00001, 0xE1A01005, 0xE5942000),
        (0xE3A00001, 0xE1A01005, 0xE5942020),
        (0xE1A01004, 0xE3A00001, 0xE1A05000),
    )
    for first, second, result in shapes:
        for pc in sites(data, (first, second), 0x320000):
            if word(data, pc + 8) >> 24 != 0xEB or word(data, pc + 12) != result:
                continue
            target = call(data, pc + 8)
            if (
                BASE < target < BASE + 0x400000
                and word(data, target) == 0xE92D4038
                and word(data, target + 4) == 0xE1A04001
                and word(data, target + 20) == 0xE5D43004
                and word(data, target + 24) == 0xE3530002
                and word(data, target + 32) == 0xE3530004
            ):
                matches.append(pc + 12)
    checked(len(matches) == 1, "expected one idle GUI dispatch call")
    return matches[0]


def descriptor(data: bytes, idc: Path) -> Descriptor:
    os = word(data, BASE + 32)
    stock = identify_word(os)
    checked(stock.model in ("cx", "cx-cas"), "expected original CX firmware")
    version = stock.version
    sdk = sdk_entry(idc)
    early = version.startswith("3.1.")
    ttbr = [
        t
        for t in range(BASE, BASE + len(data) - 16383, 16384)
        if all(word(data, t + (a >> 18)) == a | 0xC1E for a in range(BASE, 0x13E00000, 1 << 20))
    ]
    checked(len(ttbr) == 1, "expected one active CX identity map")
    record = unique(data, (0xE59F0000, 0xE12FFF1E, 270, 0xE59F0000, 0xE12FFF1E), 0x2000)
    for ix in (1, 2):
        addr = record + ix * 12
        checked(
            word(data, addr) == 0xE59F0000
            and word(data, addr + 4) == 0xE12FFF1E
            and BASE < word(data, addr + 8) < 0x13DFFF00,
            "boot record syntax",
        )
    (pre,) = [
        pc
        for pc in sites(data, (0xE92D4038, 0xE1A05000))
        if word(data, pc + 12) == 0xE59F0088 and word(data, pc + 20) == 0xE59F3084
    ]
    unmount = unique(data, (0xE92D4070, 0xE2504000, 0x0A00004A, 0xE3A00002))
    mount = unique(data, (0xE92D4FF0, 0xE3500000, 0x13510000, 0xE24DD02C, 0xE1A04001))
    checked(mount == unmount + 0x3F4 and mount == sdk + 0x1390, "unexpected VFS API layout")
    constructor = unique(data, (0xE59F3100, 0xE50B3078, 0xE59F30FC, 0xE50B3074)) - 16
    rel = rel_table(data, constructor)
    driver = literal(data, mount - 0x1230)
    mounts = literal(data, mount + 0x170)
    locks = literal(data, mount + 0x1398)
    files = literal(data, mount + 0x1878)
    checked(
        word(data, driver) == 0x004C4552
        and word(data, mounts) == driver + 20
        and word(data, mounts + 4) == driver,
        "REL not mounted",
    )
    checked(
        all(word(data, driver + 20 + 4 * i) == entry for i, entry in enumerate(rel)),
        "wrong REL table",
    )
    device = word(data, mounts + 8)
    fx = [word(data, device + 4 * i) for i in range(5)]
    checked(
        all(
            BASE < entry < constructor
            and not entry & 3
            and word(data, device - 44 + 4 * i) == entry
            for i, entry in enumerate(fx)
        ),
        "wrong FlashFX table",
    )
    check_table("PNL_REL_OPS", rel)
    check_table("PNL_DEVICE_OPS", fx)
    op = rel[OPERATIONS["OPEN"]]
    checked(
        rel[12] == op + 0x1978 and rel[15] == op + 0xEE8 and rel[23] == op - 0x220,
        "REL operation order changed",
    )
    release = call(data, rel[OPERATIONS["FLUSH"]] + 0xDC)
    drive = literal(data, release - 0x230)
    checked(drive == literal(data, release + 0x26C), "wrong REL volume")
    ntm = unique(data, (0x8FFF1000, 0x81000000), len(data))
    checked(
        word(data, ntm) == 0x8FFF1000
        and word(data, ntm + 4) == 0x81000000
        and word(data, ntm + 8) & 65535 == 1,
        "uninitialized NTM",
    )
    sample = unique(
        data,
        (
            0xE52DB004,
            0xE28DB000,
            0xE24DD014,
            0xE50B0010,
            0xE50B1014,
            0xE51B3010,
            0xE5933004,
            0xE3833D0E,
        ),
    )
    checked(
        fx[0] + 0x18000 < sample < fx[0] + 0x19000 and sites(data, (ntm,))[0] < sample,
        "NAND status routine",
    )
    live = {
        "ttbr": ttbr[0],
        "current": literal(data, pre + 20),
        "execute": literal(data, pre + 52),
        "protect": literal(data, pre + 12),
        "drivers": driver,
        "mounts": mounts,
        "locks": locks,
        "files": files,
        "device": device,
        "table_slot": literal(data, rel[0] + 40),
        "list_mutex": literal(data, release - 0x460),
        "serial_mutex": literal(data, release - 0x434),
        "drive_head": drive,
        "special_drive": literal(data, release - 0xBC),
        "native_preemption": pre,
        "native_unmount": unmount,
        "native_mount": mount,
    }
    code = [pre, unmount, mount]
    words = 0
    if not early:
        legacy = version.startswith(("3.", "4.0.0."))
        if legacy:
            # Up through 4.0.0 the owner's queue takes a full record with
            # the type in its last word. Slot 1 of the switch reopens.
            (worker,) = [
                pc - 4
                for pc in sites(data, (0xE92D4FF0,), 0x100000)
                if word(data, pc - 4) in (0xE59F040C, 0xE59F041C)
                and word(data, pc + 4) in (0xE59F6408, 0xE59F6418)
            ]
            gui4 = version.startswith("4.")
            queue = literal(data, worker + (0xD4 if gui4 else 0xD0))
            words = word(data, queue + 0x24)
            checked(
                words in (482, 484) and word(data, queue + 12) == 0x51554555, "legacy log queue"
            )
            case1 = word(data, worker + (0x100 if gui4 else 0xFC))
            checked(
                word(data, case1) == 0xE3A00001 and case1 == worker + (0x178 if gui4 else 0x170),
                "legacy log reopen command",
            )
            close = call(data, case1 - 4)
            checked(
                word(data, close + 8) == 0xE5943018 and word(data, close + 44) == 0xE5840018,
                "legacy log closed flag",
            )
            (request_site,) = [
                pc + 12
                for pc in sites(data, (0xE3A03000, 0xE1A01006), 0x100000)
                if word(data, pc + 8) & 0xFFFF0000 == 0xE59F0000 and literal(data, pc + 8) == queue
            ]
            request = call(data, request_site)
            running = literal(data, worker + 8) + (0x888 if gui4 else 0xF8)
            closed = literal(data, close + 4) + 0x18
            checked(word(data, running) == 1 and not word(data, closed), "legacy logger idle")
        else:
            close = unique(data, (0xE92D4038, 0xE59F4028, 0xE594301C, 0xE3530000, 0x18BD8038))
            if version.startswith("4.0."):
                request = unique(
                    data, (0xE92D4070, 0xE1A06000, 0xE59F0084, 0xE24DD038, 0xE5903018, 0xE1A04001)
                )
                queue = literal(data, request + 0x64)
            else:
                request = unique(data, (0xE92D40F0, 0xE59F50A8, 0xE59F40A8, 0xE5952018))
                queue = literal(data, request + 0x80)
            worker = unique(data, (0xE59F0358, 0xE92D4FF0, 0xE59F5354, 0xE28DB020))
            running = literal(data, close + 4) + 0x18
            closed = running + 4
        checked(word(data, mount - 0x4324) == 0x159F3004, "logger descriptors differ")
        live.update(
            log_running=running,
            log_closed=closed,
            log_stream=literal(data, close + 20),
            log_queue=queue,
            log_descriptors=word(data, mount - 0x4318),
            log_close=close,
            log_request=request,
            log_worker=worker,
        )
        code.extend([close, request, worker])
    checked(
        all(BASE < v < BASE + len(data) and not v & 3 for v in live.values()),
        "invalid stock data location",
    )
    if words:
        live["log_words"] = words
    return Descriptor(
        os=os,
        record=record,
        ntm=ntm,
        sample=sample,
        op=op,
        release=release,
        rel=rel,
        fx=fx,
        live=live,
        crc=[zlib.crc32(data[v - BASE : v - BASE + 32]) for v in code],
    )


def identity(data: bytes, idc: Path) -> str:
    os = word(data, BASE + 32)
    sku = identify_word(os)
    model = {"cx": "PN_BOARD_CX", "cx-cas": "PN_BOARD_CX_CAS"}[sku.model]
    read = unique(
        data,
        (0xE3500007, 0xE92D47F0, 0xE1A07000, 0xE24DD010, 0x9A000003, 0xE3E04000, 0xE1A00004),
        0x180000,
    )
    adc = unique(
        data,
        (0xE92D45F0, 0xE3500007, 0xE24DD00C, 0xE1A04000, 0xE1A05001, 0xE59D6028, 0x9A000002),
        0x180000,
    )
    state = word(data, read + 0x26C)
    active = word(data, read + 0x274) - 4
    checked(0 < active - state < 0x80 and active == word(data, read + 0x270) + 0x28, "ADC state")
    (end,) = [
        x - 24
        for x in sites(data, (0xE59FC024, 0xE52DE004, 0xE1A02000, 0xE24DD00C), 0x180000)
        if word(data, x - 28) == state and word(data, x - 24) == 0xE59F0000
    ]
    checked(adc < read < end and 4200 < end - adc < 6000, "ADC window")
    nand = unique(
        data,
        (0xE3A0C481, 0xE3A02000, 0xE28C170A, 0xE58C2380, 0xE5910000, 0xE59F3008, 0xE2100001),
        0x100000,
    )
    nand_end = unique(
        data,
        (0xE1A034A0, 0xE1A028A0, 0xE203C0FF, 0xE20210FF, 0xE3A0332E, 0xE1A02CA0, 0xE20000FF),
        0x100000,
    )
    (block,) = re.findall(r'\((0[Xx][\da-fA-F]+),\s*"flash_get_block_data_size"', idc.read_text())
    reader = int(block, 16) - 0x574
    checked(
        4000 < nand_end - nand < 4500
        and nand_end < reader
        and tuple(word(data, reader + 4 * i) for i in range(3))
        == (0xE92D4FF0, 0xE24DD01C, 0xE1A0A003),
        "stock NAND API",
    )

    def window(a: int, b: int) -> str:
        return f"{a:#x}, {b - a}, {zlib.crc32(data[a - BASE : b - BASE]):#x}"

    return f"X({os:#x}, {model}, {reader:#x}, {active:#x}, {window(adc, end)}, {window(nand, nand_end)})"


def c_record(d: Descriptor) -> str:
    live = d["live"]

    def array(values: Iterable[int]) -> str:
        return ", ".join(f"{v:#x}u" for v in values)

    fields = "\n".join(f".v_{key} = {value:#x}u," for key, value in live.items())
    info = array([d["os"], d["record"], d["ntm"], d["sample"]])
    rel = array([d["op"], live["drive_head"], live["mounts"], d["release"]])
    sku = identify_word(d["os"])
    return f"""/* {sku.model.upper()} {sku.version} */
{{
    .info = {{{info}, {{PNNS_REL_PROFILE, PN_STOCK31_RAM, {rel}, 0, 0, 0}}}},
    .live = {{
    {fields}
    .v_rel_base = {d["rel"][0]:#x}u,
    .v_fx_base = {d["fx"][0]:#x}u}},
    .code_crc = {{{array(d["crc"])}}},
}},
"""


def tokens(text: str) -> str:
    return "".join(text.replace(chr(92), "").split())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="MakeSyscalls/idc")
    parser.add_argument("--emit", action="store_true")
    parser.add_argument("captures", type=Path, nargs="+")
    args = parser.parse_args()
    host = tokens((ROOT / "legacy/CM24/source/boot/include/pn_platform_identity.h").read_text())
    stock = tokens((LAUNCHER / "pn_cx_stock.inc").read_text())
    for capture in args.captures:
        path = capture / "live" if capture.is_dir() else capture
        data = path.read_bytes()
        signature = word(data, BASE + 32)
        idc = sdk_file(args.sdk, signature)
        profile = identity(data, idc)
        service = descriptor(data, idc)
        row = "" if signature == CX450 else c_record(service)
        if args.emit:
            print(profile)
            print(row)
        else:
            checked(tokens(profile) in host, f"{capture}: identity mismatch")
            checked(tokens(row) in stock, f"{capture}: service mismatch")
            print(f"{signature:#010x} {idc.stem} OK")


if __name__ == "__main__":
    main()
