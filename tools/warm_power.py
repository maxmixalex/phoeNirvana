"""Bind the resident launcher to its own host services, independent of guest OS."""

from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]


def lookup(path: Path) -> dict[str, int]:
    # ELF retains the Thumb ISA bit on functions, unlike nm.
    with path.open("rb") as stream:
        table = ELFFile(stream).get_section_by_name(".symtab")
        return {sym.name: int(sym.entry.st_value) for sym in table.iter_symbols()}


def generate(build: Path, out: Path) -> list[str]:
    cm = lookup(build / "cm31_service.elf")
    adc = lookup(build / "cx_guest_adc.elf")
    light = lookup(build / "cx_guest_backlight.elf")
    bindings = {
        "CM_HISTORY": cm["history"],
        "CM_VALID": cm["pncm31_handoff_valid"],
        "CM_STATUS": cm["pncm31_service_status"],
        "CM_CLOCK": cm["pncm_civil_clock"],
        "CM_FAULT": cm["permanent_fault"],
        "CM_FILTER": cm["pncm_battery_filter_step"],
        "CM_CONFIG": cm["configuration"],
        "CM_BATTERY": cm["battery"],
        "CM_CHARGE": cm["charge"],
        "CX_INPUT": adc["cx_adc"],
        "CX_CONTROL": adc["cx_adc_control"],
        "CX_PANEL": light["panel"],
    }
    (out / "warm_power_bindings.h").write_text(
        "".join(f"#define PW_{name} {addr:#010x}u\n" for name, addr in bindings.items())
    )
    return [
        str(ROOT / "src/launcher_v2/warm_power.c"),
        str(ROOT / "legacy/CM24/source/boot/src/quiesce.c"),
    ]
