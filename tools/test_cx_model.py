"""Run the CX model smoke test with a compiled phoe-harness and no TI images."""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path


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
    run("--payload", "rom", "--max-instructions", "4", "--summary", "cm.json", model="cm-cas")
    cm = json.loads((work / "cm.json").read_bytes())
    if cm["ram_mib"] != 32 or cm["cm_identity_profile"]["user_lo_900a0028"] != 2:
        raise ValueError("unexpected CM identity")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path)
    with tempfile.TemporaryDirectory() as workspace:
        exercise(parser.parse_args().harness.resolve(), Path(workspace))
    print("CX synthetic ARM, HW-W display, snapshot and CM isolation passed.")


if __name__ == "__main__":
    main()
