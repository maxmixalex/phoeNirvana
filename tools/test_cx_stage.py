"""Exercise CX stock malloc and sibling reads from the stock Choose Language snapshot.

Use a 4.5.0.1180 snapshot with a 16 MiB disk in the selected instance.
The default test reads a virtual disk using native stock services. Supply
--disk, --payload and --output together to prepare a private Firebird
copy with an existing disk, a unified payload and the last-selection record.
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
        services.update(write_file=0x10439C8C, flush_file=0x10438FB4)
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
    destination = str(Path(launcher.removeprefix("A:").replace(chr(92), "/")).with_name(name))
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


def seed_pair(
    harness: Path,
    snapshot: Path,
    selected: tuple[str, str],
    work: Path,
    disk: Path,
    payload: Path,
    output: Path,
) -> None:
    """Write only inside the model. Firebird captures modified blocks in the new snapshot."""
    if output.exists():
        raise FileExistsError(output)
    if disk.stat().st_size != 0x1005800:
        raise ValueError("expected a 16 MiB disk fixture")
    with payload.open("rb") as stream:
        if stream.read(4) != b"PNCZ" or not 0 < payload.stat().st_size <= 32 << 20:
            raise ValueError("expected a unified payload")
        task = prepare(harness, snapshot, work, writing=True)
        # The debugger may stop at GUI_PC between the scheduled Tab down/up.
        # Release it at first import so no simulated modifier survives startup.
        for offset in range(0, payload.stat().st_size, 16 << 20):
            part = work / "chunk"
            part.write_bytes(stream.read(16 << 20))
            next_task = work / f"chunk-{offset}.snp"
            import_file(
                harness,
                work,
                task,
                part,
                (selected[0], "payload.pncz.tns"),
                next_task,
                append_at=offset,
            )
            task = next_task
    blank = work / "blank.snp"
    pair = work / "pair.snp"
    import_file(harness, work, task, disk, selected, blank)
    name = selected[1].encode("ascii")
    record = struct.pack("<8sI40s40s40s", b"PNMI0001", 1, name, name, b"payload.pncz.tns").ljust(
        692, b"\0"
    )
    pref = work / "boot.pnmi.tns"
    pref.write_bytes(record + struct.pack("<I", zlib.crc32(record)))
    import_file(harness, work, blank, pref, (selected[0], pref.name), pair)
    with output.open("xb") as dst, pair.open("rb") as src:
        output.chmod(0o600)
        shutil.copyfileobj(src, dst)


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("harness", type=Path)
    cli.add_argument("snapshot", type=Path)
    cli.add_argument("--disk", type=Path, help="factory disk to import into a model copy")
    cli.add_argument("--payload", type=Path, help="unified payload.pncz.tns")
    cli.add_argument("--output", type=Path, help="new GUI snapshot with the selected pair")
    instance_option(cli)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        if args.disk or args.payload or args.output:
            if not all((args.disk, args.payload, args.output)):
                cli.error("model import needs --disk, --payload and --output together")
            seed_pair(
                args.harness,
                args.snapshot,
                args.instance,
                Path(tmp),
                args.disk,
                args.payload,
                args.output,
            )
        else:
            exercise(args.harness, args.snapshot, args.instance, Path(tmp))


if __name__ == "__main__":
    main()
