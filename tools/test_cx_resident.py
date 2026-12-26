"""Execute an isolated CX REL/PNST service on ARM926 with a dedicated MMU table."""

import argparse
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from build_cx_resident import ARM, CODE, DEVICE, PAGE, ROOT, SHARED, identity
from test_cx_stock import instance_header, instance_option, updated_image

FIXTURE = ROOT / "tests/model"
PACKED = 0x12000000
TABLE = 0x13400000
ENTRY = 0x13300000
STOP = ENTRY + 0xFFF0


def make_mmu(
    rows: list[dict[str, int]], size: int, extract: bool = False, *, packed: int = PACKED
) -> bytes:
    # The model is deliberately not allowed to read any full stock RAM image.
    data = bytearray(16384)

    def set_word(pos: int, value: int) -> None:
        if struct.unpack_from("<I", data, pos)[0]:
            raise ValueError("duplicate page mapping")
        struct.pack_into("<I", data, pos, value)

    def small(va: int, pa: int, writable: bool) -> None:
        entry = (va >> 20) * 4
        l2 = struct.unpack_from("<I", data, entry)[0]
        if not l2:
            l2 = (TABLE + len(data)) | 1
            set_word(entry, l2)
            data.extend(bytes(1024))
        if l2 & 3 != 1 or (va | pa) & 4095:
            raise ValueError("invalid small page")
        pos = (l2 & -1024) - TABLE + ((va >> 12) & 255) * 4
        set_word(pos, pa | (0x552 if writable else 2))

    if size != PAGE * len(rows) or size > 2 << 20:
        raise ValueError("unexpected page packing")
    for i, row in enumerate(rows):
        if row["offset"] != i * PAGE:
            raise ValueError("unexpected page offset")
        small(row["va"], packed + i * PAGE, str(row["permissions"]) == "rw")
    for n in range(4):
        small(SHARED + n * PAGE, packed + (2 << 20) + n * PAGE, True)
    for va, region_size in (*DEVICE, (ENTRY, 1 << 20)):
        if region_size == PAGE:
            small(va, va, True)
        else:
            for base in range(va, va + region_size, 1 << 20):
                set_word((base >> 20) * 4, base | 0x402)
    if extract:
        # Model-only target for sector output. Nothing from the donor is
        # loaded into this region before the service returns each extent.
        for i in range(16):
            set_word((0x200 + i) * 4, 0x10000402 + (i << 20))
    return bytes(data)


def compile_test(cap: Path, work: Path, extract: bool = False) -> None:
    target = work / "test.elf"
    disk_link = ROOT / "src/boot_storage"
    selection: list[str | Path] = []
    if (work / "selection.h").exists():
        selection = [
            "-DPNR_SELECT_DISK",
            f"-I{cap}",
            f"-I{work}",
            f"-I{disk_link}",
            disk_link / "pn_cx_disk.c",
        ]
    subprocess.run(
        [
            *ARM,
            *selection,
            *(["-DPNR_EXTRACT"] if extract else []),
            "-include",
            cap / "selected.h",
            f"-Wl,-T,{FIXTURE / 'cx_resident.ld'},--just-symbols={cap / 'resident.elf'}",
            FIXTURE / "cx_resident.S",
            FIXTURE / "cx_resident.c",
            "-o",
            target,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", target, work / "test.bin"], check=True)


def exercise(
    harness: Path,
    cap: Path,
    work: Path,
    flash: Path,
    expected: bytes,
    cut: bool,
    target: str,
    extract_bytes: int = 0,
) -> None:
    env = os.environ.copy()
    if cut:
        env.update(PN_NAND_AUDIT=str(work / "audit"), PN_NAND_DELTA=str(work / "changes"))
    (work / "expect").write_bytes(expected)
    size = (cap / "pages.bin").stat().st_size
    command: list[str | Path] = [
        harness,
        "--model",
        "cx",
        "--cx-asic",
        "0x10000101",
        "--flash",
        flash,
        "--load",
        hex(PACKED),
        cap / "pages.bin",
        "--load",
        hex(TABLE),
        work / "tables.bin",
        "--load",
        hex(ENTRY),
        work / "test.bin",
        "--load",
        hex(ENTRY + 0x20000),
        work / "expect",
        "--entry",
        hex(ENTRY),
        "--reg",
        "13",
        hex(CODE),
        "--reg",
        "14",
        hex(STOP),
        "--stop-pc",
        hex(STOP),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "8000000000" if extract_bytes else "500000000",
        "--max-guest-us",
        "90000000" if extract_bytes else "10000000",
        "--summary",
        work / "summary",
        "--dump",
        hex(ENTRY + 0x10000),
        "256",
        work / "result",
        "--dump",
        hex(PACKED),
        str(size),
        work / "end.bin",
        *(
            ["--dump", "0x10000000", str(extract_bytes), str(work / "payload")]
            if extract_bytes
            else []
        ),
    ]
    subprocess.run(command, env=env, check=True)
    s = json.loads((work / "summary").read_bytes())
    status = struct.unpack("<64i", (work / "result").read_bytes())
    meta = json.loads((cap / "capsule.json").read_bytes())
    offsets = {row["va"]: row["offset"] for row in meta["pages"]}
    final = (work / "end.bin").read_bytes()

    path = meta["symbols"]["pnr_disk_path"]
    start = offsets[path & -PAGE] + (path & 4095)
    if final[start : start + 128] != target.encode().ljust(128, b"\0"):
        raise RuntimeError("the resident opened an unexpected disk path")

    def stats(name: str, n: int) -> tuple[int, ...]:
        addr = meta["symbols"][name]
        offset = offsets[addr & -PAGE] + (addr & 4095)
        return struct.unpack_from(f"<{n}I", final, offset)

    physical = stats("pnr_physical31_stats", 9)
    release = stats("pnr_physical31_release_stats", 2)
    runtime = stats("pnr_stats", 20)
    if (
        s["stop_reason"] != "stop-pc"
        or s["pc"] != STOP
        or s["machine_resets"]
        or s["unsupported_accesses"]
        or s["ttbr"] != TABLE
        or s["control"] & 1 != 1
        or status[0] != 100
        or physical[0] != 4
        or physical[1]
        or physical[6] != meta["outer_sectors"]
        or physical[8]
        or release != (1, 4)
        or runtime[3]
        or (extract_bytes and (status[17] * 2048 != extract_bytes or runtime[7]))
    ):
        raise RuntimeError(
            f"{s['stop_reason']} pc={s['pc']:#x} result={status[:7]} end={status[16:18]} mismatch={status[20:22]} service={physical}"
        )
    print(f"{s['instructions']} instructions, {physical[7]} barriers, peak heap {runtime[14]} B")


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("harness", type=Path)
    cli.add_argument("capsule", type=Path)
    cli.add_argument("flash", type=Path)
    cli.add_argument("--disk", type=Path)
    cli.add_argument("--reopen", action="store_true")
    cli.add_argument(
        "--extract", type=Path, help="read and compare all logical sectors of a fresh factory disk"
    )
    instance_option(cli)
    a = cli.parse_args()
    cap = a.capsule
    meta = json.loads((cap / "capsule.json").read_bytes())
    uuid, sectors = identity(a.disk)
    if (
        not a.disk and meta["storage_identity"] != {"uuid": uuid.hex(), "sectors": sectors}
    ) or sectors < 5:
        cli.error("capsule and fixture differ or too few sectors")
    if a.extract:
        if not a.disk or a.reopen or sectors > 8192 or a.extract.exists():
            cli.error(
                "extraction needs a fresh factory disk up to 16 MiB and a new path without --reopen"
            )
        expected = bytes(8192)
    elif a.disk:
        with a.disk.open("rb") as f:
            f.seek(22528 + 2048)
            expected = f.read(8192)
    else:
        expected = bytes(((i * 73 + 31) ^ (i >> 9) ^ (i >> 4)) & 0xFF for i in range(8192))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        target = meta["native_path"]
        if a.disk:
            launcher, name = a.instance
            target = launcher.rpartition("\\")[0] + "\\" + name
            selected = uuid + struct.pack("<4I", sectors, 22528 + 2048 * sectors, 1, 0)
            (work / "selection.h").write_text(
                instance_header(a.instance)
                + "static const unsigned char selected_disk[32]={"
                + ",".join(map(str, selected))
                + "};\n"
            )
        compile_test(cap, work, bool(a.extract))
        tables = make_mmu(meta["pages"], (cap / "pages.bin").stat().st_size, bool(a.extract))
        (work / "tables.bin").write_bytes(tables)
        exercise(
            a.harness,
            cap,
            work,
            a.flash,
            expected,
            a.reopen,
            target,
            sectors * 2048 if a.extract else 0,
        )
        if a.extract:
            got = (work / "payload").read_bytes()
            with a.disk.open("rb") as f:
                f.seek(22528)
                if got != f.read():
                    raise RuntimeError("extracted guest sectors differ from factory disk")
            with a.extract.open("xb") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(got)
            print(f"matched all {sectors} sectors, {len(got)} bytes")
        if a.reopen:
            changed = bytes(v ^ 0x63 for v in expected)
            exercise(a.harness, cap, work, updated_image(work, a.flash), changed, False, target)
        print(f"resident path {target}")


if __name__ == "__main__":
    main()
