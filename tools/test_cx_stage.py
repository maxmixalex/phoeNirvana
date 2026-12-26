"""Exercise CX stock malloc or seed a disposable model copy using stock stdio.

Pass --files (a release tree), --output and --instance FOLDER/NAME to seed
a private model snapshot for check_launcher. Add --disk to include a PNVD.
Without these options, run the independent historical allocator experiment.
"""

import argparse
import json
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from test_cx_stock import GUI_PC, instance_header, instance_option, run

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "tests/model"
START = 0x13C00000
END = START + 0xFFF0
SERVICES = {
    "stock_alloc": 0x10433D24,
    "stage_free": 0x10433CB0,
    "open_file": 0x10439660,
    "close_file": 0x10438E80,
    "read_file": 0x10439804,
    "seek_file": 0x104399F8,
    "tell_file": 0x10439B4C,
}


def compile_case(work: Path, selected: tuple[str, str], *, writing: bool = False) -> Path:
    launcher, disk = selected
    native = launcher.removeprefix("A:").replace(chr(92), "/")
    (work / "selection.h").write_text(instance_header((native, disk)), encoding="ascii")
    services = dict(SERVICES)
    inputs = [ROOT / "src/launcher_v2/cx_stage.c", MODEL / "cx_stage.c"]
    if writing:
        services.update(write_file=0x10439C8C, flush_file=0x10438FB4, stock_mkdir=0x1043FD84)
        inputs = [MODEL / "cx_stage_put.c"]
    binary = work / "stage.bin"
    elf = binary.with_suffix(".elf")
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-marm",
            "-Os",
            "-nostdlib",
            "-ffreestanding",
            "-fno-builtin",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{work}",
            f"-I{ROOT / 'src/launcher_v2'}",
            f"-I{ROOT / 'src/boot_storage'}",
            *inputs,
            f"-Wl,-T,{MODEL / 'cx_stage.ld'}",
            *(f"-Wl,--defsym={name}={pc:#x}" for name, pc in services.items()),
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    return binary


def prepare(harness: Path, snapshot: Path, work: Path, *, writing: bool = False) -> Path:
    task = work / "gui.snp"
    scratch = work / "scratch"
    base = 0x12400000 if writing else START
    span = START + 0x11000 - base
    run(
        harness,
        work,
        snapshot,
        "--max-guest-us",
        "900000",
        "--max-instructions",
        "100000000",
        "--key-at-us",
        "80000",
        "6",
        "9",
        "1",
        "--key-at-us",
        "180000",
        "6",
        "9",
        "0",
        "--dump",
        hex(base),
        hex(span),
        scratch,
        "--snapshot-out",
        task,
        stop=GUI_PC,
    )
    if scratch.read_bytes() != bytes(span):
        raise RuntimeError("model scratch already in use")
    scratch.unlink()
    return task


def exercise(harness: Path, snapshot: Path, selected: tuple[str, str], work: Path) -> None:
    binary = compile_case(work, selected)
    task = prepare(harness, snapshot, work)
    result = work / "result"
    run(
        harness,
        work,
        task,
        "--load",
        hex(START),
        binary,
        "--entry",
        hex(START),
        "--reg",
        "14",
        hex(END),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "3200000000",
        "--max-guest-us",
        "30000000",
        "--dump",
        hex(START + 0x10000),
        "60",
        result,
        stop=END,
    )
    report = struct.unpack("<15I", result.read_bytes())
    (
        head,
        rc,
        allocation,
        aligned,
        length,
        pnst,
        mast,
        _,
        marker,
        released,
        done,
        hole,
        busy,
        large,
        small,
    ) = report
    if (
        not head
        or rc
        or not allocation
        or aligned != (allocation + 4095) & ~4095
        or length != 0x1005800
        or pnst != 0x54534E50
        or mast != 0x5453414D
        or marker != 0xCA
        or released
        or done != 100
    ):
        raise RuntimeError(f"stock read failed: {report}")
    if not (hole and busy and not large and small):
        raise RuntimeError(f"unexpected fragmented allocation result: {report[11:]}")
    print(f"1 MiB app + 23 MiB aligned at {aligned:#x}, read {length:,} bytes, released")
    print("After fragmenting the heap, 12 MiB succeeded and 23 MiB failed.")


def import_file(
    harness: Path,
    work: Path,
    task: Path,
    source: Path,
    selected: tuple[str, str],
    target: Path,
    *,
    append_at: int = 0,
) -> None:
    launcher, name = selected
    destination = str(Path(launcher.removeprefix("A:").replace(chr(92), "/")).parent / name)
    length = source.stat().st_size
    (work / "writeselect.h").write_text(
        f"#define SELECTED_NAME {json.dumps(destination)}\n#define FILE_BYTES {length}u\n#define APPEND_AT {append_at}u\n",
        encoding="ascii",
    )
    program = compile_case(work, selected, writing=True)
    result = work / "result"
    run(
        harness,
        work,
        task,
        "--key-at-us",
        "1000",
        "6",
        "9",
        "0",
        "--load",
        "0x12400000",
        source,
        "--load",
        hex(START),
        program,
        "--entry",
        hex(START),
        "--reg",
        "14",
        hex(END),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "5500000000",
        "--max-guest-us",
        "40000000",
        "--dump",
        hex(START + 0x10000),
        "24",
        result,
        "--snapshot-out",
        target,
        stop=END,
    )
    report = struct.unpack("<6I", result.read_bytes())
    if not report[0] or report[1:] != (100, length, length, 0, 0):
        raise RuntimeError(f"stock import of {name} failed: {report}")
    print(f"{destination} imported through stock file I/O, {length:,} bytes", flush=True)


def seed_record(
    harness: Path,
    snapshot: Path,
    selected: tuple[str, str],
    work: Path,
    disk: Path | None,
    files: Path,
    output: Path,
    *,
    prepared: bool,
) -> None:
    """Use the same filesystem package layout as a manually prepared calculator."""
    if output.exists():
        raise FileExistsError(output)
    launcher, name = selected
    os_files = sorted((files / "os").glob("*.pnos.tns"))
    if not os_files:
        raise ValueError("no operating systems found in the release tree")
    paths = [*os_files, *sorted((files / "runtime").glob("*.pnrt.tns"))]
    imports = [(f.relative_to(files).as_posix(), f) for f in paths]
    if disk is not None:
        record = name.removesuffix(".pnsc.tns")
        with disk.open("rb") as stream:
            stream.seek(11 * 2048 + 128)
            tag, _, identity, _ = struct.unpack("<8sIII", stream.read(20))
        if tag != b"PNVD0001" or not identity:
            raise ValueError("expected a PNVD fixture with a boot record ID")
        note = struct.pack("<4sIII", b"PNBR", 1, identity, 1)
        preference = work / "state.pnbr.tns"
        preference.write_bytes((note + struct.pack("<I", zlib.crc32(note))).ljust(4096, b"\0"))
        imports.extend(
            [(f"boot/{record}/disk.pnvd.tns", disk), ("boot/state.pnbr.tns", preference)]
        )
    task = snapshot if prepared else prepare(harness, snapshot, work, writing=True)
    part = work / "chunk"
    index = 0
    for relative, source in imports:
        with source.open("rb") as stream:
            for offset in range(0, source.stat().st_size, 16 << 20):
                part.write_bytes(stream.read(16 << 20))
                index += 1
                next_task = work / f"import-{index}.snp"
                import_file(
                    harness, work, task, part, (launcher, relative), next_task, append_at=offset
                )
                if task != snapshot:
                    task.unlink()
                task = next_task
    with output.open("xb") as dst, task.open("rb") as src:
        output.chmod(0o600)
        shutil.copyfileobj(src, dst)


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("harness", type=Path)
    cli.add_argument("snapshot", type=Path)
    cli.add_argument("--disk", type=Path, help="factory disk to import into a model copy")
    cli.add_argument("--files", type=Path, help="release tree with os/ and runtime/")
    cli.add_argument("--prepared", action="store_true", help="snapshot already stopped in the GUI")
    cli.add_argument("--output", type=Path, help="new GUI snapshot with the selected record")
    instance_option(cli)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        if args.disk or args.files or args.output:
            if not all((args.files, args.output)):
                cli.error("model import needs --files and --output together")
            seed_record(
                args.harness,
                args.snapshot,
                args.instance,
                Path(tmp),
                args.disk,
                args.files,
                args.output,
                prepared=args.prepared,
            )
        else:
            exercise(args.harness, args.snapshot, args.instance, Path(tmp))


if __name__ == "__main__":
    main()
