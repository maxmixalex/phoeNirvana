"""Attach the shared Settings and first-run UI to the exact CX guest."""

import hashlib
import json
import struct
import subprocess
from pathlib import Path

from build_cx_close import NEST_ENTRY, RETAINED, SETTINGS_PAGE, symbols
from build_cx_resident import ROOT
from pn_ui_text import catalog, settings_page, welcome_imports

from cx_guest.boot import BASE, BUILD, branch

# One page for the status labels, five for the shared Welcome and its decoder.
WELCOME = SETTINGS_PAGE + 4096
LIMIT = 0x11700000
FIRST_SETUP = 0x1002E298
ORIGINAL_WELCOME = 0x1002D8CC


def check_ui(work: Path) -> None:
    """Verify the original UI calls including the unmodified Factory Defaults dialog."""
    sites = (
        0x10021968,
        ORIGINAL_WELCOME,
        FIRST_SETUP,
        0x10041050,
        0x1004C998,
        0x1004CAD4,
        0x10061FFC,
        0x10070390,
        0x1025DF68,
        0x1025E1E0,
        0x105F61F4,
        0x105F6268,
        0x109D7CA8,
        0x109D9CF4,
        0x10BDC704,
    )
    digest = hashlib.sha256()
    with (work / "entry.bin").open("rb") as entry:
        for address in sites:
            entry.seek(address - BASE)
            digest.update(entry.read(48))
        entry.seek(FIRST_SETUP - BASE)
        original = entry.read(4)
    if (
        digest.hexdigest() != "2c656e184260d6d482797f36dac638e8cd10264c6d46bc84021200480589db55"
        or original != struct.pack("<I", branch(FIRST_SETUP, ORIGINAL_WELCOME, True))
    ):
        raise ValueError("Unexpected CX II non-CAS dialog layout")


def build_welcome(
    out: Path,
    *,
    version: str = "6.4.0.74",
    guest_cas: bool = False,
    guest_exact: bool = False,
    exports: dict[int, int] | None = None,
) -> Path:
    """Use the same four pages, typography and localizations as the CM guest."""
    source = ROOT / "src/welcome/pn_welcome.c"
    strings = source.with_suffix(".json").read_text(encoding="utf-8")
    if strings.count("CX II CAS") != 15:
        raise ValueError("Missing Welcome model label")
    # The non-CAS build directly links the same bounded decoder used on CM.
    if not guest_cas:
        strings = strings.replace("CX II CAS", "CX II-T" if guest_exact else "CX II")
    (out / "welcome.inc").write_text(
        welcome_imports(exports) + catalog(strings, measured=True, decoder=0, version=version)
    )
    linker = out / "welcome.ld"
    linker.write_text(
        "ENTRY(pnw_first_setup)\n"
        f"SECTIONS {{ . = {WELCOME:#x}; .text : {{ KEEP(*(.first)) *(.text*) *(.rodata*) *(.welcome_storage) }}\n"
        " /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.note*) *(.comment*) } }\n"
    )
    elf = out / "welcome.elf"
    subprocess.run(
        [
            *BUILD,
            "-ffunction-sections",
            "-fdata-sections",
            "-fstack-usage",
            f"-I{out}",
            f"-Wl,--gc-sections,-T,{linker}",
            source,
            ROOT / "src/compat/cm24_font_bank.c",
            "-o",
            elf,
        ],
        check=True,
    )
    binary = out / "welcome.bin"
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    if (
        symbols(elf)["pnw_first_setup"][0] != WELCOME
        or not 0 < binary.stat().st_size <= LIMIT - WELCOME
    ):
        raise ValueError("Welcome exceeds the CX UI reservation")
    return binary


def product_ui(work: Path, out: Path, close: Path, exported: dict[str, int]) -> list[str]:
    check_ui(work)
    folder = out / "ui"
    folder.mkdir(mode=0o700)
    phase = exported["pnnd_boot_phase"]
    sectors = int(json.loads((close / "close.json").read_bytes())["bindings"]["DISK_COUNT"])
    if (
        RETAINED + (out / "nest/nest.bin").stat().st_size > SETTINGS_PAGE
        or not NEST_ENTRY <= phase <= SETTINGS_PAGE - 4
        or not 0x11538000 <= sectors <= 0x1153BFFC
        or (phase | sectors) & 3
    ):
        raise ValueError("CX status pointers or module extent outside reservation")
    # Both values come from this build's live symbols. Do not cache the
    # launcher's initial disk capacity or guess Ndless availability.
    revision = hashlib.sha256(
        (close / "close.bin").read_bytes() + (out / "nest/nest.bin").read_bytes()
    ).hexdigest()[:9]
    page, _ = settings_page(
        phase, revision, sectors, ["TI-Nspire™ CX", "4.5.0.1180", "6.4.0.74", "64 MiB"]
    )
    labels = folder / "settings.bin"
    labels.write_bytes(page)
    welcome = build_welcome(folder)
    return [
        "--load",
        hex(SETTINGS_PAGE),
        str(labels),
        "--load",
        hex(WELCOME),
        str(welcome),
        "--set32",
        hex(FIRST_SETUP),
        hex(branch(FIRST_SETUP, WELCOME, True)),
    ]
