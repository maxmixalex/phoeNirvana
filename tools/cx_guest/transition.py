"""Execute one CX desktop task through the real CM SRAM transition on an ARM926."""

import argparse
import json
import os
import struct
import subprocess
from pathlib import Path

from cx_live_bindings import headers
from test_cx_stock import GUI_PC, ROOT, instance_header, instance_option, run

FIXTURES = Path(__file__).resolve().parents[2] / "tests/model"
STAGE = 0x12500000
LENGTH = 23 << 20
TASK = STAGE + LENGTH
GUEST = 0x10000000
RAM_END = 0x14000000


def prepare(harness: Path, snapshot: Path, out: Path) -> None:
    """Enter the active 4.5 GUI task and reserve test-only unloaded RAM."""
    span = out / "span"
    try:
        run(
            harness,
            out,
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
            hex(STAGE),
            hex(LENGTH + 0x40000),
            span,
            "--snapshot-out",
            out / "gui.snp",
            stop=GUI_PC,
        )
        if span.stat().st_size != LENGTH + 0x40000 or any(span.read_bytes()):
            raise ValueError("model task or stage would overwrite active stock memory")
    finally:
        span.unlink(missing_ok=True)


def build(gate: Path, live: Path, out: Path, instance: tuple[str, str]) -> int:
    cm = ROOT / "legacy/CM24/source/boot"
    src = ROOT / "src"
    cap = gate / "cap"
    abi, expect = headers(live.read_bytes())
    (out / "live.h").write_text(abi)
    (out / "expected_stock_code.h").write_text(expect)
    (out / "selection.h").write_text(instance_header(instance))
    (out / "pn_stage_build.h").touch()
    sectors = int(json.loads((cap / "capsule.json").read_bytes())["storage_identity"]["sectors"])
    flags = [
        "arm-none-eabi-gcc",
        "-std=c11",
        "-mcpu=arm926ej-s",
        "-marm",
        "-mfloat-abi=soft",
        "-ffreestanding",
        "-fno-builtin",
        "-Os",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-nostdlib",
        f"-I{out}",
        f"-I{cm}/include",
        f"-I{cm}/compressed",
        f"-I{cm}/compressed/freestanding",
        f"-I{src}/cx64_boot",
        f"-I{src}/boot_display",
        "-DPN_CX64_LCD",
        "-DPN_COMPRESSED_FAST_MEMORY",
    ]

    def link(name: str, script: str, *inputs: Path | str) -> int:
        elf = out / f"{name}.elf"
        binary = out / f"{name}.bin"
        subprocess.run(
            [*flags, f"-Wl,-T,{FIXTURES / script},--gc-sections", *inputs, "-o", elf], check=True
        )
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
        return binary.stat().st_size

    stage = link(
        "sram",
        "cx_flat.ld",
        "-DPN_MODEL_IN_SRAM",
        cm / "src/compressed_sram.S",
        FIXTURES / "cx_transfer.c",
        cm / "compressed/memory.c",
    )
    if not 0 < stage <= 0xD000 or stage % 4:
        raise ValueError("invalid SRAM stage size")
    (out / "transfer.h").write_text(
        f"#define SRAM_BYTES {stage}u\n#define GATE_SECTORS {sectors}u\n"
    )
    subprocess.run(
        [
            *flags,
            "-include",
            src / "cx64_boot/pn_cx64_decode.h",
            "-c",
            cm / "src/quiesce.c",
            "-o",
            out / "quiesce.o",
        ],
        check=True,
    )
    subprocess.run([*flags, "-c", cm / "src/compressed_enter.S", "-o", out / "enter.o"], check=True)
    link(
        "host",
        "cx_task.ld",
        f"-I{cap}",
        *(
            f"-I{src}/{item}"
            for item in (
                "launcher_v2",
                "boot_storage",
                "stock_container",
                "resident",
                "si3_runtime",
                "virtual_disk",
            )
        ),
        "-include",
        out / "live.h",
        "-include",
        cap / "selected.h",
        out / "quiesce.o",
        out / "enter.o",
        cm / "src/sram_prepare.c",
        cm / "compressed/crc32.c",
        FIXTURES / "cx_transfer.c",
        src / "launcher_v2/pn_cx_record.c",
        src / "launcher_v2/pn_cx_storage.c",
        src / "launcher_v2/pn_live_vfs.c",
        src / "boot_storage/pn_cx_disk.c",
        src / "stock_container/stock31_selected.c",
        src / "stock_container/pnsc_transaction.c",
        "-lgcc",
    )
    return sectors


def execute(harness: Path, guest: Path, out: Path, sectors: int, continuous: bool) -> None:
    cmd: list[str | Path] = [
        harness,
        "--model",
        "cx",
        "--cx-asic",
        "0x10000101",
        "--snapshot-in",
        out / "gui.snp",
        "--load",
        hex(STAGE),
        guest,
        "--load",
        hex(TASK),
        out / "host.bin",
        "--load",
        hex(TASK + 0x20000),
        out / "sram.bin",
        "--entry",
        hex(TASK),
        "--reg",
        "14",
        hex(TASK + 0xFFF0),
        "--summary",
        out / "result.json",
        "--stop-on-bad",
        "--stop-on-fault",
        "--no-instruction-tail",
    ]
    if continuous:
        cmd.extend(
            [
                "--max-guest-us",
                "30000000",
                "--max-instructions",
                "5500000000",
                "--frame-dir",
                out,
                "--frame",
                out / "final.ppm",
            ]
        )
        for t in (9, 12, 15, 21, 29):
            cmd.extend(["--frame-at-us", str(t * 1000000)])
    else:
        cmd.extend(
            [
                "--max-guest-us",
                "2000000",
                "--max-instructions",
                "200000000",
                "--stop-pc",
                hex(GUEST),
                "--snapshot-out",
                out / "end.snp",
                "--dump",
                hex(TASK + 0x10000),
                "48",
                out / "trace",
                "--dump",
                "0xa4012eb0",
                "512",
                out / "record",
                "--dump",
                "0x116c0000",
                "270",
                out / "slot",
            ]
        )
    env = dict(os.environ, PN_NAND_DELTA=str(out / "changes"))
    with (out / "log").open("wb") as log:
        subprocess.run(cmd, env=env, stdout=log, stderr=log, check=True)
    result = json.loads((out / "result.json").read_bytes())
    if result["machine_resets"] or result["unsupported_accesses"]:
        raise RuntimeError("unexpected model reset or unsupported access")
    if continuous:
        if result["stop_reason"] != "guest-time-limit":
            raise RuntimeError(f"unexpected stop: {result['stop_reason']}")
    else:
        trace = struct.unpack("<12I", (out / "trace").read_bytes())
        if (result["stop_reason"], result["pc"], result["registers"][13]) != (
            "stop-pc",
            GUEST,
            RAM_END,
        ) or (trace[:6] != (34, GUEST, RAM_END, 0, 0, 0) or trace[8:] != (0, sectors, 0, 0)):
            raise RuntimeError(f"handoff did not complete: {trace!r}")
        for reference, name in (("boot-record.bin", "record"), ("stock-0.bin", "slot")):
            path = guest.parent / reference
            if path.is_file() and path.read_bytes() != (out / name).read_bytes():
                raise RuntimeError(f"{name} does not match same-machine loader data")
    print(
        f"{result['instructions']} instructions, {result['stop_reason']}, zero resets or unsupported accesses"
    )


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("harness", "gate", "snapshot", "live", "guest", "out"):
        cli.add_argument(arg, type=lambda x: Path(x).resolve())
    instance_option(cli)
    cli.add_argument(
        "--run", action="store_true", help="continue for 30 seconds instead of stopping at OS entry"
    )
    args = cli.parse_args()
    if args.guest.stat().st_size != LENGTH:
        raise ValueError("expected a 23 MiB flat guest image")
    args.out.mkdir(mode=0o700)
    sectors = build(args.gate, args.live, args.out, args.instance)
    prepare(args.harness, args.snapshot, args.out)
    execute(args.harness, args.guest, args.out, sectors, args.run)


if __name__ == "__main__":
    main()
