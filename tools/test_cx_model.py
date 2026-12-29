"""Run the CX model smoke test with a compiled phoe-harness and no TI images."""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from prepare_cx2 import model_header


def panel_payload() -> bytes:
    writes = [
        (0xC0000010, 0x10020000),  # UPBASE
        (0xC0000018, 0x12D),  # LCD enabled, TFT, RGB565
        (0xC0000C00, 0x11),  # cursor enabled, bank 1
        (0xC0000C08, 0x00FF00),
        (0xC0000C0C, 0x0000FF),
        (0xC0000900, 0xAAAAAA5A),  # palette 1 twice, then transparent
        (0xC0000C10, (31 << 16) | 9),
        (0xC0000C14, 1),  # clip the first pixel
    ]
    # ARM: load two literals, store a word through r0, branch over both literals.
    code = bytearray()
    for addr, value in writes:
        code.extend(struct.pack("<6I", 0xE59F0008, 0xE59F1008, 0xE5801000, 0xEA000001, addr, value))
    code.extend(struct.pack("<I", 0xEAFFFFFE))
    return bytes(code)


def read_id_payload() -> bytes:
    # ARM926. Issue READID, read four bytes into r3..r6, then repeat
    # the command and read the same bus response as one word into r7.
    return struct.pack(
        "<13I",
        0xE59F0024,
        0xE59F1024,
        0xE3A02000,
        0xE5802000,
        *(0xE5D10000 | (r << 12) for r in range(3, 7)),
        0xE5802000,
        0xE5917000,
        0xEAFFFFFE,
        0x81200480,
        0x81280000,
    )


def exercise(harness: Path, work: Path) -> None:
    def run(*args: str, model: str = "cx", expect: int = 0) -> None:
        cmd = [str(harness), "--model", model]
        if model == "cx":
            cmd += ["--cx-asic", "0x10000101"]
        if model == "cm-cas":
            cmd += ["--cm-identity-profile", "baseline-cm-cas"]
        completed = subprocess.run(
            [*cmd, *args], cwd=work, capture_output=True, check=False, timeout=30
        )
        if completed.returncode != expect:
            raise RuntimeError(f"{args!r} returned {completed.returncode}: {completed.stderr!r}")

    (work / "payload").write_bytes(panel_payload())
    (work / "rom").write_bytes(struct.pack("<I", 0xEAFFFFFE))
    run("--create-flash", "flash")
    (work / "readid").write_bytes(read_id_payload())
    for args, expected in [
        ([], [0xEC, 0xA1, 0x01, 0x15, 0xA1EC]),
        (["--nand-read-id", "0x98a18015"], [0x98, 0xA1, 0x80, 0x15, 0x1580A198]),
        (["--nand-read-id", "0xc8a18015"], [0xC8, 0xA1, 0x80, 0x15, 0x1580A1C8]),
    ]:
        run(
            "--payload",
            "readid",
            "--flash",
            "flash",
            "--max-instructions",
            "16",
            "--summary",
            "id.json",
            *args,
        )
        state = json.loads((work / "id.json").read_bytes())
        if state["unsupported_accesses"] or state["registers"][3:8] != expected:
            raise ValueError(f"unexpected READID response {state['registers'][3:8]}")

    run(
        "--payload",
        "payload",
        "--flash",
        "flash",
        "--boot1",
        "rom",
        "--snapshot-out",
        "snap",
        "--summary",
        "summary.json",
        "--frame",
        "frame.ppm",
        "--set32",
        str(0x10020000 + 2 * (240 * 15 + 6)),
        "0xf800",
        "--max-instructions",
        "64",
    )
    report = json.loads((work / "summary.json").read_bytes())
    if (
        report["product"],
        report["ram_mib"],
        report["features"],
        report["unsupported_accesses"],
    ) != (0x100, 64, 0x185, 0):
        raise ValueError("unexpected CX hardware or unsupported MMIO access")
    frame = (work / "frame.ppm").read_bytes()
    pixels = frame.removeprefix(b"P6\n320 240\n255\n")
    for x, y, rgb in [(15, 6, "ff0000"), (31, 9, "0000ff"), (31, 10, "000000"), (32, 9, "00ff00")]:
        offset = (x + 320 * y) * 3
        if pixels[offset : offset + 3].hex() != rgb:
            raise ValueError(f"unexpected HW-W pixel at {x}, {y}")
    data = json.loads((work / "summary.json").read_text())
    if data["cx_identity_profile"]["asic_900a0000"] != 0x10000101:
        raise ValueError("model ignored the reported silicon revision")
    run("--snapshot-in", "snap", "--observe-only", "--frame", "restored.ppm")
    if frame != (work / "restored.ppm").read_bytes():
        raise ValueError("snapshot did not preserve the frame")
    run("--snapshot-in", "snap", "--observe-only", model="cm-cas", expect=2)

    # Row panels scan the same clipped cursor horizontally. Independently
    # put a red pixel at x=15 in the word covering pixels 14 and 15 on row 6.
    for model, features in (("cm-cas", 5), ("cx", 5), ("cx-cas", 0x85)):
        run(
            "--payload",
            "payload",
            "--max-instructions",
            "64",
            "--features",
            hex(features),
            "--frame",
            "landscape.ppm",
            "--set32",
            str(0x10020000 + 2 * (320 * 6 + 14)),
            "0xf8000000",
            model=model,
        )
        pixels = (work / "landscape.ppm").read_bytes().removeprefix(b"P6\n320 240\n255\n")
        for x, y, rgb in [
            (15, 6, "ff0000"),
            (9, 31, "0000ff"),
            (10, 31, "000000"),
            (9, 32, "00ff00"),
        ]:
            offset = (x + 320 * y) * 3
            if pixels[offset : offset + 3].hex() != rgb:
                raise ValueError(f"{model} {features:#x}: unexpected row pixel at {x}, {y}")
    run("--payload", "rom", "--max-instructions", "4", "--summary", "cm.json", model="cm-cas")
    cm = json.loads((work / "cm.json").read_bytes())
    if cm["ram_mib"] != 32 or cm["cm_identity_profile"]["user_lo_900a0028"] != 2:
        raise ValueError("unexpected CM identity")

    # Smoke-test CX II reset with an independent ARM fixture. No TI ROM is needed.
    (work / "cx2.dat").write_bytes(model_header())
    (work / "wrong.dat").write_bytes(model_header().replace(b"\x00\x1d", b"\x00\x1c"))
    run("--create-flash", "wrong.img", "--manuf", "wrong.dat", model="cx2", expect=2)
    if (work / "wrong.img").exists():
        raise ValueError("accepted an incompatible product")
    (work / "cx2.reset").write_bytes(
        struct.pack("<4I", 0xE59F0004, 0xE5901000, 0xEAFFFFFE, 0x900A0000)
    )
    loader = work / "loader.test"
    loader.write_bytes(b"test loader" + bytes(2048) + b"end")
    run(
        "--create-flash",
        "cx2.img",
        "--manuf",
        "cx2.dat",
        "--preload-osloader",
        loader.name,
        model="cx2",
    )
    with (work / "cx2.img").open("rb") as stream:
        stream.seek(8 * 64 * 2112)
        if stream.read(2048) != loader.read_bytes()[:2048]:
            raise ValueError("wrong CX II OS Loader partition")
        stream.seek(64, 1)
        if stream.read(14) != loader.read_bytes()[2048:]:
            raise ValueError("CX II OS Loader crosses spare area")
    loader.write_bytes(bytes(3 * 64 * 2048 + 1))
    run(
        "--create-flash",
        "oversize.img",
        "--manuf",
        "cx2.dat",
        "--preload-osloader",
        loader.name,
        model="cx2",
        expect=2,
    )
    run(
        "--boot1",
        "cx2.reset",
        "--flash",
        "cx2.img",
        "--max-instructions",
        "8",
        "--summary",
        "cx2.json",
        model="cx2",
    )
    ii = json.loads((work / "cx2.json").read_bytes())
    if (
        ii["product"],
        ii["ram_mib"],
        ii["sram_bytes"],
        ii["registers"][1],
        ii["unsupported_accesses"],
    ) != (0x1D0, 64, 262144, 0x202, 0):
        raise ValueError("wrong CX II reset or identity")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path)
    with tempfile.TemporaryDirectory() as workspace:
        exercise(parser.parse_args().harness.resolve(), Path(workspace))
    print("CX row and column panels, READID, snapshot, CM isolation and CX II reset passed.")


if __name__ == "__main__":
    main()
