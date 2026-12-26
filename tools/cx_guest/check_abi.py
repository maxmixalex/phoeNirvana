"""Compare the 6.4 guest service entries against a local Ndless SDK tree."""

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
    "opendir",
    "readdir",
    "closedir",
    "mkdir",
    "rmdir",
    "fopen",
    "fread",
    "fseek",
    "ftell",
    "fopen_vararg",
    "file_exists",
    "NU_Done",
    "NU_Get_Next",
    "NU_Get_First",
    "NU_Current_Dir",
    "NU_Set_Current_Dir",
    "NU_Truncate",
    "NU_Seek",
    "NU_Read",
    "NU_Delete",
    "NU_Close",
    "TCC_Create_Task",
    "TCC_Terminate_Task",
    "TCC_Resume_Task",
    "TCT_Local_Control_Interrupts",
    "TCT_Check_Stack",
    "TCT_Protect",
    "TCT_Unprotect",
    "DMC_Allocate_Memory",
    "DMC_Deallocate_Memory",
    "DMC_Create_Memory_Pool",
    "IOC_Request_Driver",
    "show_dialog_box2_",
    "refresh_docbrowser",
    "log_system_vaarg",
    "TI_SR_NewArchive",
    "TI_SR_deleteArchive",
    "open_document",
    "get_documents_dir",
    "getcwd",
    "malloc",
    "free",
    "realloc",
)

# Each range denotes the same subsystem as the actual CAS caller. IDC repeats
# names across libraries. Source order (last occurrence) selects other APIs.
SUBSYSTEM = {
    "get_documents_dir": 0x1002,  # GUI documents helper
    "getcwd": 0x1049,  # VFS, not the document-relative wrapper
    "unlink": 0x1049,
    "malloc": 0x1042,  # C runtime allocator family
    "free": 0x1042,
    "realloc": 0x1042,
}


def read_idc(path: Path) -> dict[str, set[int]]:
    """Read labels as data. Some SDK names have multiple unrelated entries."""
    by_name: dict[str, set[int]] = {}
    for address, name in re.findall(
        r'^\s*MakeName\s*\(\s*(0x[\da-fA-F]+)\s*,\s*"([^"]+)"\s*\)\s*;',
        path.read_text(),
        re.MULTILINE,
    ):
        by_name.setdefault(name, set()).add(int(address, 16))
    return by_name


def macro(symbol: str) -> str:
    return "PNG_" + symbol.removeprefix("TCC_").removesuffix("_Pointer").upper().rstrip("_")


def entries(records: dict[str, set[int]], origin: str) -> dict[str, int]:
    addresses: dict[str, int] = {}
    for symbol in SYMBOLS:
        sites = records.get(symbol, set())
        if symbol in SUBSYSTEM:
            sites = {a for a in sites if a >> 16 == SUBSYSTEM[symbol]}
        if len(sites) != 1:
            raise ValueError(f"{origin}: missing or ambiguous {symbol}")
        addresses[symbol] = next(iter(sites))
    return addresses


def verify(idc: Path, cas: bool) -> dict[str, int]:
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
    expected = entries(read_idc(idc), idc.name)
    if set(macros) != {macro(k) for k in expected} | {"PNG_OS_WORD"}:
        raise ValueError("guest header and checked symbol list differ")
    for symbol, site in expected.items():
        if int(macros[macro(symbol)], 16) != site:
            raise ValueError(f"{idc.name}: mismatched {symbol}")
    # In a full SDK checkout the OS word is recorded separately from the IDC labels.
    version_source = idc.resolve().parent / "../../../resources/utils.c"
    if version_source.is_file():
        family = "CAS" if cas else "non-CAS"
        pattern = rf"case\s+(0x\w+):\s*//\s*6\.4\.0\.74 {family} CX II\s*$"
        words = re.findall(pattern, version_source.read_text(), re.MULTILINE)
        if len(words) != 1 or int(words[0], 16) != int(macros["PNG_OS_WORD"], 16):
            raise ValueError(f"{version_source.name}: mismatched {family} OS word")
    print(f"{idc.name}: {len(expected)} guest symbols agree")
    return expected


def check_settings(calls: bytes, settings: int, targets: tuple[int, int, int]) -> None:
    """Compare the first native Settings action to our create/enable/append calls."""
    if len(set(targets)) != 3:
        raise ValueError("menu calls alias one another")
    for offset, expected in zip((0xAC, 0xBC, 0xC8), targets, strict=True):
        branch = int.from_bytes(calls[offset : offset + 4], "little")
        distance = (branch & 0x7FFFFF) - (branch & 0x800000)
        if branch >> 24 != 0xEB or settings + offset + 8 + 4 * distance != expected:
            raise ValueError(f"Settings call mismatch at +{offset:#x}")


def check_menu_image(image: Path, cas: bool) -> None:
    # Only the first action of the native Settings builder is read.
    macros = subprocess.check_output(
        [
            "cc",
            "-dM",
            "-E",
            f"-DPN_GUEST_CAS={int(cas)}",
            "-x",
            "c",
            ROOT / "src/save_service/pn_guest_ui64.h",
        ],
        text=True,
    )
    values = {
        name: int(site, 16)
        for name, site in re.findall(r"^#define PNGUI_(\w+) (0x\w+)u$", macros, re.MULTILINE)
    }
    settings = values["SETTINGS"]
    with image.open("rb") as stream:
        stream.seek(settings - 0x10000000)
        check_settings(
            stream.read(0xCC),
            settings,
            (values["MENU_CREATE"], values["MENU_ENABLE"], values["MENU_APPEND"]),
        )
    print("Original Settings menu calls agree", "CAS" if cas else "non-CAS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("idc", type=Path)
    parser.add_argument(
        "--compare", action="store_true", help="show individually bound guest entries"
    )
    parser.add_argument(
        "--noncas-ram", type=Path, help="local CX II 6.4 RAM starting at 0x10000000"
    )
    parser.add_argument(
        "--cas-ram", type=Path, help="local CX II CAS 6.4 RAM starting at 0x10000000"
    )
    args = parser.parse_args()
    if args.noncas_ram:
        check_menu_image(args.noncas_ram, False)
    if args.cas_ram:
        check_menu_image(args.cas_ram, True)
    noncas = verify(args.idc.resolve() / "OS_ncascx2-6.4.0.74.idc", False)
    cas = verify(args.idc.resolve() / "OS_cascx2-6.4.0.74.idc", True)
    if args.compare:
        print("non-CAS    CAS        symbol")
        for name in SYMBOLS:
            print(f"{noncas[name]:08x}   {cas[name]:08x}   {name}")
