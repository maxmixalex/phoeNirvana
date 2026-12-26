"""Compare the guest file-service table against a local Ndless SDK tree."""

import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYMBOLS = (
    "stat",
    "open",
    "read",
    "write",
    "close",
    "rename",
    "unlink",
    "errno_addr",
    "TCC_Current_Task_Pointer",
    "fflush",
    "fclose",
    "ferror",
    "fwrite",
)


def verify(idc: Path, cas: bool) -> None:
    table = subprocess.check_output(
        [
            "cc",
            "-dM",
            "-E",
            f"-DPN_GUEST_CAS={int(cas)}",
            "-x",
            "c",
            ROOT / "src/save_service/pn_guest_64.h",
        ],
        text=True,
    )
    macros = dict(re.findall(r"^#define (PNG_\w+) (0x\w+)u$", table, re.MULTILINE))
    records = re.findall(r'MakeName\s*\(\s*(0x\w+),\s*"([^"]+)"\)', idc.read_text())
    for symbol in SYMBOLS:
        sites = {int(a, 16) for a, name in records if name == symbol}
        macro = "PNG_" + symbol.removeprefix("TCC_").removesuffix("_Pointer").upper()
        # Select the VFS unlink entry, alongside open and rename, over the GUI wrapper.
        if symbol == "unlink":
            sites = {a for a in sites if 0x10490000 <= a < 0x104A0000}
        if sites != {int(macros[macro], 16)}:
            raise ValueError(f"{idc.name}: missing, ambiguous or mismatched {symbol}")
    print(f"{idc.name}: {len(SYMBOLS)} symbols agree")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("idc", type=Path)
    args = parser.parse_args()
    for family in ("ncascx2", "cascx2"):
        verify(args.idc / f"OS_{family}-6.4.0.74.idc", family == "cascx2")
